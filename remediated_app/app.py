import functools
import os
import re
from flask import Flask, request, jsonify, render_template_string, send_file, make_response
import config
import database
import auth
import utils

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def current_user():
    token = request.cookies.get("session_id") or request.headers.get("X-Session-Token")
    return auth.get_user_by_token(token)


def require_auth(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        return fn(user, *args, **kwargs)
    return wrapper


def require_role(role_name: str):
    def decorator(fn):
        @functools.wraps(fn)
        @require_auth
        def wrapper(user, *args, **kwargs):
            if user["role"] != role_name:
                return jsonify({"error": "Forbidden"}), 403
            return fn(user, *args, **kwargs)
        return wrapper
    return decorator


@app.after_request
def apply_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "northgate-expense-portal"})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    user = auth.authenticate_user(username, password)
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    token = auth.create_session(user["id"])
    resp = make_response(jsonify({"user": user}))
    resp.set_cookie(
        "session_id",
        token,
        httponly=True,
        secure=config.SESSION_COOKIE_SECURE,
        samesite="Lax",
        max_age=3600,
    )
    return resp


@app.route("/search", methods=["GET"])
@require_auth
def search_expenses(user):
    term = request.args.get("q", "").strip()[:100]
    pattern = f"%{term}%"
    conn = database.get_connection()
    if user["role"] == "admin":
        rows = [
            dict(r) for r in conn.execute(
                "SELECT id, user_id, title, amount, category, status FROM expenses WHERE title LIKE ?",
                (pattern,),
            ).fetchall()
        ]
    else:
        rows = [
            dict(r) for r in conn.execute(
                "SELECT id, user_id, title, amount, category, status FROM expenses WHERE user_id = ? AND title LIKE ?",
                (user["id"], pattern),
            ).fetchall()
        ]
    conn.close()

    # Pass untrusted data as template context variable so Jinja2 auto-escapes HTML.
    template = """<!doctype html>
<html lang="en">
  <body>
    <h2>Search results for: {{ term }}</h2>
    <p>Matches found: {{ count }}</p>
  </body>
</html>"""
    return render_template_string(template, term=term, count=len(rows))


@app.route("/expenses/<int:expense_id>", methods=["GET"])
@require_auth
def get_expense(user, expense_id):
    conn = database.get_connection()
    row = conn.execute(
        "SELECT id, user_id, title, amount, category, status, receipt_file FROM expenses WHERE id = ?",
        (expense_id,),
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    if user["role"] != "admin" and row["user_id"] != user["id"]:
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(dict(row))


@app.route("/expenses/<int:expense_id>/approve", methods=["POST"])
@require_role("admin")
def approve_expense(_admin_user, expense_id):
    conn = database.get_connection()
    cur = conn.execute(
        "UPDATE expenses SET status = 'approved' WHERE id = ?",
        (expense_id,),
    )
    conn.commit()
    updated = cur.rowcount
    conn.close()
    if updated == 0:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"id": expense_id, "status": "approved"})


@app.route("/receipts", methods=["GET"])
@require_auth
def download_receipt(user):
    filename = request.args.get("file", "")
    if not SAFE_FILENAME_RE.match(filename) or ".." in filename:
        return jsonify({"error": "Invalid filename"}), 400

    base_dir = os.path.realpath(config.UPLOAD_DIR)
    target_path = os.path.realpath(os.path.join(base_dir, filename))
    if os.path.commonpath([base_dir, target_path]) != base_dir:
        return jsonify({"error": "Forbidden path"}), 400

    conn = database.get_connection()
    row = conn.execute(
        "SELECT user_id FROM expenses WHERE receipt_file = ?",
        (filename,),
    ).fetchone()
    conn.close()
    if not row or not os.path.isfile(target_path):
        return jsonify({"error": "File not found"}), 404
    if user["role"] != "admin" and row["user_id"] != user["id"]:
        return jsonify({"error": "Forbidden"}), 403

    return send_file(target_path, as_attachment=True, download_name=os.path.basename(target_path))


@app.route("/admin/export", methods=["GET"])
@require_role("admin")
def admin_export(_admin_user):
    folder = request.args.get("folder", ".")
    try:
        files = utils.export_audit_summary(folder)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"files": files})


@app.route("/preferences/import", methods=["POST"])
@require_auth
def import_preferences(_user):
    data = request.get_json(silent=True) or {}
    raw_json = data.get("payload", "")
    try:
        prefs = utils.load_saved_preferences(raw_json)
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"loaded": prefs})


@app.route("/vendors/preview", methods=["GET"])
@require_role("admin")
def preview_vendor(_admin_user):
    url = request.args.get("url", "")
    try:
        body = utils.fetch_vendor_metadata(url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except OSError:
        return jsonify({"error": "Unable to reach vendor host"}), 502
    return jsonify({"preview": body})


@app.route("/expenses/import-xml", methods=["POST"])
@require_auth
def import_expense_xml(_user):
    xml_body = request.get_data(as_text=True)
    try:
        parsed = utils.parse_expense_xml(xml_body)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "Malformed XML payload"}), 400
    return jsonify(parsed)


if __name__ == "__main__":
    database.init_db()
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
