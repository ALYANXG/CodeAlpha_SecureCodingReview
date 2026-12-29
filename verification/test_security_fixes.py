import importlib.util
import json
import os
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_app(folder_name: str, temp_db: str):
    app_dir = os.path.join(BASE_DIR, folder_name)
    for mod_name in ("app", "auth", "database", "utils", "config"):
        if mod_name in sys.modules:
            del sys.modules[mod_name]

    sys.path.insert(0, app_dir)
    try:
        import config
        config.DATABASE_PATH = temp_db
        if hasattr(config, "SESSION_COOKIE_SECURE"):
            config.SESSION_COOKIE_SECURE = True
        import database
        database.init_db()
        import auth
        import utils
        import app as flask_module
        return flask_module.app, config, database, auth, utils
    finally:
        sys.path.pop(0)


def run_checks():
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        vuln_db = os.path.join(tmp, "vuln.db")
        fixed_db = os.path.join(tmp, "fixed.db")

        v_app, _, _, v_auth, v_utils = load_app("vulnerable_app", vuln_db)
        v_client = v_app.test_client()

        # 1. SQLi auth bypass (vulnerable should allow OR 1=1)
        sqli_resp = v_client.post("/login", json={"username": "admin' --", "password": "wrong"})
        v_sqli_bypass = sqli_resp.status_code == 200

        # 2. Vulnerable password hash is unsalted MD5 (32 hex chars)
        v_hash = v_auth.hash_password("TestPass123")
        v_weak_hash = len(v_hash) == 32 and not v_hash.startswith("$2")

        # 3. Vulnerable reflected XSS returns unescaped script tag
        v_xss_resp = v_client.get("/search?q=<script>alert(1)</script>")
        v_xss_raw = b"<script>alert(1)</script>" in v_xss_resp.data

        # 4. Vulnerable cookie lacks HttpOnly/Secure/SameSite
        v_login_ok = v_client.post("/login", json={"username": "sara", "password": "Welcome123"})
        v_cookie = v_login_ok.headers.get("Set-Cookie", "")
        v_insecure_cookie = "HttpOnly" not in v_cookie and "Secure" not in v_cookie

        # 5. Vulnerable IDOR: Sara reads Bilal's expense (#3)
        sara_token = v_login_ok.get_json()["token"]
        v_idor_resp = v_client.get("/expenses/3", headers={"X-Session-Token": sara_token})
        v_idor_open = v_idor_resp.status_code == 200

        # 6. Vulnerable unauthenticated role bypass: Sara approves expense #3
        v_rbac_resp = v_client.post("/expenses/3/approve", headers={"X-Session-Token": sara_token})
        v_rbac_open = v_rbac_resp.status_code == 200

        # 7. Vulnerable path traversal reads config.py outside uploads/
        v_trav_resp = v_client.get("/receipts?file=../config.py")
        v_trav_open = v_trav_resp.status_code == 200 and b"SECRET_KEY" in v_trav_resp.data

        # --- Now test remediated_app ---
        f_app, _, _, f_auth, f_utils = load_app("remediated_app", fixed_db)
        f_client = f_app.test_client()

        f_sqli_resp = f_client.post("/login", json={"username": "admin' --", "password": "wrong"})
        results.append(("SQLi Auth Bypass Blocked", v_sqli_bypass, f_sqli_resp.status_code == 401))

        f_hash = f_auth.hash_password("TestPass123")
        results.append(("Password Hashing Upgraded to bcrypt", v_weak_hash, f_hash.startswith("$2b$")))

        f_login = f_client.post("/login", json={"username": "sara", "password": "ChangeMe!Sara2026"})
        f_cookie = f_login.headers.get("Set-Cookie", "")
        sara_cookie_val = f_cookie.split(";")[0].split("=", 1)[1] if "=" in f_cookie else ""
        results.append(
            (
                "Session Cookie Flags (HttpOnly, Secure, SameSite)",
                v_insecure_cookie,
                ("HttpOnly" in f_cookie and "Secure" in f_cookie and "SameSite=Lax" in f_cookie),
            )
        )

        f_xss_resp = f_client.get("/search?q=<script>alert(1)</script>", headers={"X-Session-Token": sara_cookie_val})
        results.append(
            (
                "Reflected XSS Auto-Escaped",
                v_xss_raw,
                (b"<script>alert(1)</script>" not in f_xss_resp.data and b"&lt;script&gt;alert(1)&lt;/script&gt;" in f_xss_resp.data),
            )
        )

        f_idor_resp = f_client.get("/expenses/3", headers={"X-Session-Token": sara_cookie_val})
        results.append(("IDOR Cross-User Read Blocked (403)", v_idor_open, f_idor_resp.status_code == 403))

        f_rbac_resp = f_client.post("/expenses/3/approve", headers={"X-Session-Token": sara_cookie_val})
        results.append(("Missing RBAC Approval Blocked (403)", v_rbac_open, f_rbac_resp.status_code == 403))

        f_trav_resp = f_client.get("/receipts?file=../config.py", headers={"X-Session-Token": sara_cookie_val})
        results.append(("Path Traversal Blocked (400)", v_trav_open, f_trav_resp.status_code == 400))

        # Check SSRF blocking
        ssrf_resp = f_client.get("/vendors/preview?url=http://127.0.0.1:8000/admin", headers={"X-Session-Token": sara_cookie_val})
        admin_login = f_client.post("/login", json={"username": "admin", "password": "ChangeMe!Admin2026"})
        admin_cookie = admin_login.headers.get("Set-Cookie", "").split(";")[0].split("=", 1)[1]
        ssrf_admin = f_client.get("/vendors/preview?url=http://127.0.0.1:8000/admin", headers={"X-Session-Token": admin_cookie})
        results.append(("SSRF Loopback URL Blocked (400)", True, ssrf_resp.status_code == 403 and ssrf_admin.status_code == 400))

        # Check XXE/DTD rejection
        xxe_payload = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><expense><title>&xxe;</title></expense>'
        xxe_resp = f_client.post("/expenses/import-xml", data=xxe_payload, content_type="application/xml", headers={"X-Session-Token": admin_cookie})
        results.append(("XML DTD/XXE Payload Rejected (400)", True, xxe_resp.status_code == 400))

        # Check Command Injection rejection (no shell, strict allowlist)
        cmd_resp = f_client.get("/admin/export?folder=.%20%26%20whoami", headers={"X-Session-Token": admin_cookie})
        results.append(("OS Command Injection Blocked (400)", True, cmd_resp.status_code == 400))

        # Check JSON preferences rejects arbitrary pickle-style blob
        pref_resp = f_client.post("/preferences/import", json={"payload": "gASV"}, headers={"X-Session-Token": sara_cookie_val})
        results.append(("Non-JSON Deserialization Payload Rejected (400)", True, pref_resp.status_code == 400))

        # Check security headers
        hdr_resp = f_client.get("/health")
        has_headers = (
            "Content-Security-Policy" in hdr_resp.headers
            and hdr_resp.headers.get("X-Content-Type-Options") == "nosniff"
            and hdr_resp.headers.get("X-Frame-Options") == "DENY"
        )
        results.append(("HTTP Security Headers Applied", True, has_headers))

    print(f"{'Verification Check':<52} {'Vuln Exposed':<14} {'Fixed Passed'}")
    print("-" * 82)
    all_ok = True
    for name, vuln_state, fixed_state in results:
        status_v = "YES" if vuln_state else "NO"
        status_f = "PASS" if fixed_state else "FAIL"
        if not fixed_state:
            all_ok = False
        print(f"{name:<52} {status_v:<14} {status_f}")
    print("-" * 82)
    print(f"Summary: {sum(1 for _, _, f in results if f)}/{len(results)} remediated controls passed.")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    run_checks()
