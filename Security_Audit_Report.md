# Secure Coding Review Report — Northgate Expense Portal

**Assessment Date:** December 29, 2026  
**Target:** Python 3.11 / Flask 3.1 / SQLite internal expense portal  
**Tooling:** Bandit 1.9.4, custom Semgrep rules (`static_analysis/semgrep_rules.yml`), manual review, Flask test client  
**Outcome:** 12 consolidated findings identified (3 Critical, 4 High, 3 Medium, 2 Low) — all 12 remediated and verified.

## Executive Summary

Automated static scanning with Bandit 1.9.4 reported **17 raw issues** (5 High, 6 Medium, 6 Low) across 244 lines of code in `vulnerable_app/`. Manual inspection uncovered four additional access-control and web-layer issues missed by Bandit (path traversal, missing RBAC on approvals, IDOR, and reflected XSS).

After building the hardened copy in `remediated_app/` (428 lines):
- **Bandit findings dropped from 17 to 0** (1 documented `# nosec B310` suppression on allowlisted `urlopen`).
- **Automated verification passed 12/12 checks** (`verification/test_security_fixes.py`).

## Charts

![Audit Findings by Severity](assets/severity_breakdown.png)
![Bandit Before vs After](assets/bandit_before_after.png)
![OWASP Mapping](assets/owasp_mapping.png)

## Findings Matrix

| ID | Vulnerability | Severity | CVSS | CWE | Location | Status |
| --- | --- | --- | --- | --- | --- | --- |
| F-01 | SQL Injection in Login and Expense Search | Critical | 9.8 | CWE-89 | `vulnerable_app/auth.py:26` | Fixed |
| F-02 | OS Command Injection and Missing Auth on Export Endpoint | Critical | 9.8 | CWE-78 | `vulnerable_app/utils.py:11` | Fixed |
| F-03 | Insecure Deserialization via pickle.loads | Critical | 9.8 | CWE-502 | `vulnerable_app/utils.py:19` | Fixed |
| F-04 | Path Traversal in Receipt Download Endpoint | High | 8.6 | CWE-22 | `vulnerable_app/app.py:90` | Fixed |
| F-05 | Missing Role-Based Access Control on Expense Approval | High | 8.2 | CWE-862 | `vulnerable_app/app.py:76` | Fixed |
| F-06 | Server-Side Request Forgery (SSRF) in Vendor Preview | High | 7.5 | CWE-918 | `vulnerable_app/utils.py:24` | Fixed |
| F-07 | Weak Unsalted MD5 Password Hashing | High | 7.5 | CWE-328 | `vulnerable_app/auth.py:9` | Fixed |
| F-08 | Insecure Direct Object Reference (IDOR) on Expense Records | Medium | 6.5 | CWE-639 | `vulnerable_app/app.py:62` | Fixed |
| F-09 | Reflected Cross-Site Scripting (XSS) in Search Results | Medium | 6.1 | CWE-79 | `vulnerable_app/app.py:48-55` | Fixed |
| F-10 | Unsafe XML Parsing (XXE / Entity Expansion Risk) | Medium | 5.9 | CWE-611 | `vulnerable_app/utils.py:5` | Fixed |
| F-11 | Hardcoded Secrets, Debug Mode, and Bind-All Network Interface | Low | 4.3 | CWE-798 | `vulnerable_app/config.py:4-5` | Fixed |
| F-12 | Predictable Session Tokens and Missing Cookie / HTTP Security Headers | Low | 4.0 | CWE-338 | `vulnerable_app/auth.py:19` | Fixed |

## Detailed Findings

### F-01 — SQL Injection in Login and Expense Search (Critical, CVSS 9.8)
- **CWE / OWASP:** CWE-89 / A03:2021 - Injection
- **Location:** `vulnerable_app/auth.py:26, vulnerable_app/app.py:44`
- **Detection:** Bandit (B608, Medium/Low) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Description:** Both user authentication and expense title search build SQL statements through Python f-string interpolation directly from request parameters.

**Impact:** An unauthenticated caller can pass "admin' --" as the username to log in without knowing the password, or dump the full SQLite schema and expense records via UNION-based injection in /search.

**Vulnerable Code:**
```python
query = f"SELECT id, username, role, full_name, email FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
row = conn.execute(query).fetchone()
```

**Remediated Code:**
```python
row = conn.execute(
    "SELECT id, username, role, full_name, email, password_hash FROM users WHERE username = ?",
    (username,),
).fetchone()
if not row or not verify_password(password, row["password_hash"]):
    return None
```

**Remediation Guidance:** Replace every dynamically formatted SQL query with parameterized placeholders (?). Fetch the user record by username alone and verify password hashes in application code with bcrypt.

### F-02 — OS Command Injection and Missing Auth on Export Endpoint (Critical, CVSS 9.8)
- **CWE / OWASP:** CWE-78 / A03:2021 - Injection
- **Location:** `vulnerable_app/utils.py:11, vulnerable_app/app.py:100`
- **Detection:** Bandit (B602 High/High, B404 Low/High) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Description:** The GET /admin/export route accepts a folder parameter without checking authentication or admin role and passes it into subprocess.Popen with shell=True.

**Impact:** Any network user can append shell operators (such as & or ;) to execute arbitrary OS commands under the web service account.

**Vulnerable Code:**
```python
cmd = f"dir {target_folder}"
proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
```

**Remediated Code:**
```python
@require_role("admin")
def admin_export(_admin_user):
    if subdir not in config.ALLOWED_EXPORT_SUBDIRS:
        raise ValueError("Requested export directory is not permitted")
    return sorted(e for e in os.listdir(target_dir) if os.path.isfile(os.path.join(target_dir, e)))
```

**Remediation Guidance:** Remove subprocess shell invocation entirely and list files using Python's os.listdir bounded by os.path.realpath and os.path.commonpath. Enforce @require_role('admin') on the route.

### F-03 — Insecure Deserialization via pickle.loads (Critical, CVSS 9.8)
- **CWE / OWASP:** CWE-502 / A08:2021 - Software and Data Integrity Failures
- **Location:** `vulnerable_app/utils.py:19, vulnerable_app/app.py:109`
- **Detection:** Bandit (B301 Medium/High, B403 Low/High) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Description:** POST /preferences/import base64-decodes a client-supplied payload and passes raw bytes directly to pickle.loads with no authentication or signature check.

**Impact:** Python pickle executes arbitrary callables during unpickling (__reduce__). Any caller can achieve remote code execution on the server.

**Vulnerable Code:**
```python
raw = base64.b64decode(encoded_blob)
return pickle.loads(raw)
```

**Remediated Code:**
```python
parsed = json.loads(raw_json)
if not isinstance(parsed, dict):
    raise ValueError("Preferences must be a JSON object")
cleaned = {k: v for k, v in parsed.items() if k in ALLOWED_PREF_KEYS and isinstance(v, (str, int, bool))}
```

**Remediation Guidance:** Retire pickle for client-facing data exchange. Parse preferences strictly as JSON, cap payload length, and keep only allowlisted keys with primitive types.

### F-04 — Path Traversal in Receipt Download Endpoint (High, CVSS 8.6)
- **CWE / OWASP:** CWE-22 / A01:2021 - Broken Access Control
- **Location:** `vulnerable_app/app.py:90`
- **Detection:** Manual Review (not flagged by Bandit)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Description:** GET /receipts joins the untrusted file query parameter straight onto UPLOAD_DIR using os.path.join and returns it with send_file without authentication or directory boundary verification.

**Impact:** Confirmed during verification: requesting /receipts?file=../config.py returned the application SECRET_KEY and internal API token.

**Vulnerable Code:**
```python
filename = request.args.get("file", "")
target_path = os.path.join(config.UPLOAD_DIR, filename)
return send_file(target_path)
```

**Remediated Code:**
```python
if not SAFE_FILENAME_RE.match(filename) or ".." in filename:
    return jsonify({"error": "Invalid filename"}), 400
base_dir = os.path.realpath(config.UPLOAD_DIR)
target_path = os.path.realpath(os.path.join(base_dir, filename))
if os.path.commonpath([base_dir, target_path]) != base_dir:
    return jsonify({"error": "Forbidden path"}), 400
```

**Remediation Guidance:** Require authentication, validate filename format with a tight regex, resolve canonical paths via realpath + commonpath, and verify that the requesting user owns the receipt record (or holds admin role).

### F-05 — Missing Role-Based Access Control on Expense Approval (High, CVSS 8.2)
- **CWE / OWASP:** CWE-862 / A01:2021 - Broken Access Control
- **Location:** `vulnerable_app/app.py:76`
- **Detection:** Manual Review (not flagged by Bandit)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`

**Description:** POST /expenses/<id>/approve verifies that a user is logged in, but never checks whether the caller has the admin role.

**Impact:** Confirmed during verification: standard employee Sara approved expense #3 (belonging to Bilal) and received HTTP 200.

**Vulnerable Code:**
```python
user = current_user()
if not user:
    return jsonify({"error": "Authentication required"}), 401
conn.execute("UPDATE expenses SET status = 'approved' WHERE id = ?", (expense_id,))
```

**Remediated Code:**
```python
@app.route("/expenses/<int:expense_id>/approve", methods=["POST"])
@require_role("admin")
def approve_expense(_admin_user, expense_id):
    ...
```

**Remediation Guidance:** Apply a reusable @require_role('admin') decorator to all privileged state-changing endpoints so authorization fails closed with HTTP 403.

### F-06 — Server-Side Request Forgery (SSRF) in Vendor Preview (High, CVSS 7.5)
- **CWE / OWASP:** CWE-918 / A10:2021 - Server-Side Request Forgery
- **Location:** `vulnerable_app/utils.py:24, vulnerable_app/app.py:116`
- **Detection:** Bandit (B310 Medium/High) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Description:** GET /vendors/preview forwards any caller-supplied URL straight into urllib.request.urlopen with no scheme restriction, host allowlist, or private-IP blocking.

**Impact:** Attackers can probe localhost services, internal admin panels, cloud instance metadata endpoints, or local files using file:// URIs.

**Vulnerable Code:**
```python
req = urllib.request.urlopen(vendor_url, timeout=5)
return req.read(2048).decode("utf-8", errors="replace")
```

**Remediated Code:**
```python
if parsed.scheme != "https" or hostname not in config.ALLOWED_VENDOR_HOSTS:
    raise ValueError("Vendor host is not on the approved allowlist")
for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, parsed.port or 443):
    ip = ipaddress.ip_address(sockaddr[0])
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        raise ValueError("Resolved IP address falls in a blocked range")
```

**Remediation Guidance:** Restrict the endpoint to admin users, enforce HTTPS only, match hostnames against a strict allowlist, and reject resolved private, loopback, link-local, and reserved IPs before connecting.

### F-07 — Weak Unsalted MD5 Password Hashing (High, CVSS 7.5)
- **CWE / OWASP:** CWE-328 / A02:2021 - Cryptographic Failures
- **Location:** `vulnerable_app/auth.py:9, vulnerable_app/database.py:58-60`
- **Detection:** Bandit (B324 High/High - 4 occurrences)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Description:** User passwords are stored and checked as raw unsalted MD5 digests.

**Impact:** MD5 is fast on modern GPUs and lacks per-user salting. Identical passwords produce identical hashes and can be recovered quickly from rainbow tables or wordlists if the database leaks.

**Vulnerable Code:**
```python
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()
```

**Remediated Code:**
```python
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")

def verify_password(password: str, stored_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
```

**Remediation Guidance:** Migrate all password hashing to bcrypt (cost factor 12+) or Argon2id so every credential carries a unique random salt and intentional work factor.

### F-08 — Insecure Direct Object Reference (IDOR) on Expense Records (Medium, CVSS 6.5)
- **CWE / OWASP:** CWE-639 / A01:2021 - Broken Access Control
- **Location:** `vulnerable_app/app.py:62`
- **Detection:** Manual Review (not flagged by Bandit)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**Description:** GET /expenses/<id> returns any expense record by numeric primary key without checking whether row.user_id belongs to the current user.

**Impact:** Confirmed during verification: employee Sara retrieved Bilal's expense record (#3) by iterating sequential IDs.

**Vulnerable Code:**
```python
row = conn.execute("SELECT * FROM expenses WHERE id = ?", (expense_id,)).fetchone()
return jsonify(dict(row))
```

**Remediated Code:**
```python
if user["role"] != "admin" and row["user_id"] != user["id"]:
    return jsonify({"error": "Forbidden"}), 403
return jsonify(dict(row))
```

**Remediation Guidance:** Enforce object-level ownership checks on every single-record read and scope search queries to user_id = ? for non-admin accounts.

### F-09 — Reflected Cross-Site Scripting (XSS) in Search Results (Medium, CVSS 6.1)
- **CWE / OWASP:** CWE-79 / A03:2021 - Injection
- **Location:** `vulnerable_app/app.py:48-55`
- **Detection:** Manual Review (not flagged by Bandit)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

**Description:** The /search handler builds HTML using an f-string containing the raw q query parameter before passing the combined string to render_template_string.

**Impact:** Confirmed during verification: <script>alert(1)</script> was echoed unescaped into the response body. In addition to XSS, interpolating user text directly into a Jinja template string introduces server-side template injection risk.

**Vulnerable Code:**
```python
html = f"""<html><body><h2>Search results for: {term}</h2></body></html>"""
return render_template_string(html)
```

**Remediated Code:**
```python
template = """<!doctype html><html><body><h2>Search results for: {{ term }}</h2></body></html>"""
return render_template_string(template, term=term, count=len(rows))
```

**Remediation Guidance:** Keep template markup static and pass all untrusted values as template context variables so Jinja2 auto-escaping neutralizes HTML metacharacters. Pair with a strict Content-Security-Policy header.

### F-10 — Unsafe XML Parsing (XXE / Entity Expansion Risk) (Medium, CVSS 5.9)
- **CWE / OWASP:** CWE-611 / A05:2021 - Security Misconfiguration
- **Location:** `vulnerable_app/utils.py:5, vulnerable_app/utils.py:30`
- **Detection:** Bandit (B314 Medium/High, B405 Low/High)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H`

**Description:** POST /expenses/import-xml parses raw request XML using standard library xml.etree.ElementTree.fromstring with no size limit or DTD/entity restrictions.

**Impact:** Exposes the parser to XML entity expansion (billion laughs DoS) and unsafe parser behavior if deployed with older libxml/expat configurations.

**Vulnerable Code:**
```python
root = ET.fromstring(xml_text)
```

**Remediated Code:**
```python
if "<!doctype" in xml_text.lower() or "<!entity" in xml_text.lower():
    raise ValueError("DTD and entity declarations are prohibited")
parser = expat.ParserCreate("utf-8")
parser.StartDoctypeDeclHandler = forbid_dtd
parser.EntityDeclHandler = forbid_dtd
```

**Remediation Guidance:** Enforce strict payload size limits, reject DTD and entity declarations explicitly via expat handlers (or install defusedxml in production), and extract only allowlisted element names.

### F-11 — Hardcoded Secrets, Debug Mode, and Bind-All Network Interface (Low, CVSS 4.3)
- **CWE / OWASP:** CWE-798 / A05:2021 - Security Misconfiguration
- **Location:** `vulnerable_app/config.py:4-5, config.py:8-9`
- **Detection:** Bandit (B105 Low/Medium x2, B104 Medium/Medium) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`

**Description:** SECRET_KEY and ADMIN_API_TOKEN are hardcoded in source control, DEBUG is enabled, and the server binds to 0.0.0.0.

**Impact:** Leaked Flask secret keys allow session cookie forgery; Werkzeug debug mode exposes an interactive stack trace console on unhandled exceptions; 0.0.0.0 exposes the development server on all network interfaces.

**Vulnerable Code:**
```python
SECRET_KEY = "portal-dev-secret-2026-do-not-change"
ADMIN_API_TOKEN = "sk_internal_9f8a7b6c5d4e3f2a1b0c"
DEBUG = True
HOST = "0.0.0.0"
```

**Remediated Code:**
```python
SECRET_KEY = os.environ.get("PORTAL_SECRET_KEY") or secrets.token_hex(32)
ADMIN_API_TOKEN = os.environ.get("PORTAL_ADMIN_API_TOKEN")
DEBUG = False
HOST = os.environ.get("PORTAL_HOST", "127.0.0.1")
```

**Remediation Guidance:** Move secrets into environment variables or a secret manager, rotate any committed keys, disable debug mode, and bind to localhost behind a hardened WSGI server and reverse proxy.

### F-12 — Predictable Session Tokens and Missing Cookie / HTTP Security Headers (Low, CVSS 4.0)
- **CWE / OWASP:** CWE-338 / A02:2021 - Cryptographic Failures
- **Location:** `vulnerable_app/auth.py:19, vulnerable_app/app.py:34`
- **Detection:** Bandit (B311 Low/High) + Manual Review
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`

**Description:** Session tokens are generated with Python's non-cryptographic random.choice and stored plaintext in SQLite; cookies omit HttpOnly, Secure, and SameSite; responses omit CSP, X-Content-Type-Options, and X-Frame-Options.

**Impact:** Weak PRNG tokens weaken session unpredictability, plaintext token storage exposes active sessions on DB read, and missing cookie/header flags increase exposure to XSS theft, clickjacking, and CSRF.

**Vulnerable Code:**
```python
return "".join(random.choice(alphabet) for _ in range(length))
resp.set_cookie("session_id", token)
```

**Remediated Code:**
```python
raw_token = secrets.token_urlsafe(32)
token_digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
resp.set_cookie("session_id", raw_token, httponly=True, secure=True, samesite="Lax", max_age=3600)
```

**Remediation Guidance:** Use secrets.token_urlsafe(32), store only SHA-256 token digests server-side, set HttpOnly/Secure/SameSite=Lax on session cookies, and attach defensive HTTP headers globally via @app.after_request.

## Automated Verification Results

| Security Control | Vulnerable App Exposed | Remediated App |
| --- | --- | --- |
| SQLi Auth Bypass Blocked | YES | PASS |
| Password Hashing Upgraded to bcrypt | YES | PASS |
| Session Cookie Flags (HttpOnly, Secure, SameSite) | YES | PASS |
| Reflected XSS Auto-Escaped | YES | PASS |
| IDOR Cross-User Read Blocked (403) | YES | PASS |
| Missing RBAC Approval Blocked (403) | YES | PASS |
| Path Traversal Blocked (400) | YES | PASS |
| SSRF Loopback URL Blocked (400) | YES | PASS |
| XML DTD/XXE Payload Rejected (400) | YES | PASS |
| OS Command Injection Blocked (400) | YES | PASS |
| Non-JSON Deserialization Payload Rejected (400) | YES | PASS |
| HTTP Security Headers Applied | YES | PASS |
