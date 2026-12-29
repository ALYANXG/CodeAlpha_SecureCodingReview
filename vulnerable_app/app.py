import os
from flask import Flask, request, jsonify, render_template_string, send_file, make_response
import config
import database
import auth
import utils

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY


def current_user():
    token = request.cookies.get("session_id") or request.headers.get("X-Session-Token")
    return auth.get_user_by_token(token)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "northgate-expense-portal"})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    user = auth.authenticate_user(username, password)
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    token = auth.create_session(user["id"])
    resp = make_response(jsonify({"user": user, "token": token}))
    # Missing HttpOnly, Secure, and SameSite cookie attributes.
    resp.set_cookie("session_id", token)
    return resp


@app.route("/search", methods=["GET"])
def search_expenses():
    term = request.args.get("q", "")
    conn = database.get_connection()
    # SQL injection in LIKE clause.
    sql = f"SELECT id, user_id, title, amount, category, status FROM expenses WHERE title LIKE '%{term}%'"
    rows = [dict(r) for r in conn.execute(sql).fetchall()]
    conn.close()

    # Reflected XSS via raw HTML string interpolation.
    html = f"""
    <html>
      <body>
        <h2>Search results for: {term}</h2>
        <p>Matches found: {len(rows)}</p>
      </body>
    </html>
    """
    return render_template_string(html)


@app.route("/expenses/<int:expense_id>", methods=["GET"])
def get_expense(expense_id):
    user = current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    conn = database.get_connection()
    # IDOR: does not verify expense ownership or admin role.
    row = conn.execute("SELECT * FROM expenses WHERE id = ?", (expense_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    return jsonify(dict(row))


@app.route("/expenses/<int:expense_id>/approve", methods=["POST"])
def approve_expense(expense_id):
    user = current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    # Missing role-based access control: any authenticated employee can approve.
    conn = database.get_connection()
    conn.execute("UPDATE expenses SET status = 'approved' WHERE id = ?", (expense_id,))
    conn.commit()
    conn.close()
    return jsonify({"id": expense_id, "status": "approved"})


@app.route("/receipts", methods=["GET"])
def download_receipt():
    filename = request.args.get("file", "")
    # Path traversal: joins untrusted filename without canonical boundary check.
    target_path = os.path.join(config.UPLOAD_DIR, filename)
    if not os.path.isfile(target_path):
        return jsonify({"error": "File not found"}), 404
    return send_file(target_path)


@app.route("/admin/export", methods=["GET"])
def admin_export():
    folder = request.args.get("folder", ".")
    # Missing authentication + OS command injection inside export_audit_summary.
    output = utils.export_audit_summary(folder)
    return jsonify({"output": output})


@app.route("/preferences/import", methods=["POST"])
def import_preferences():
    data = request.get_json(silent=True) or {}
    encoded = data.get("payload", "")
    prefs = utils.load_saved_preferences(encoded)
    return jsonify({"loaded": str(prefs)})


@app.route("/vendors/preview", methods=["GET"])
def preview_vendor():
    url = request.args.get("url", "")
    body = utils.fetch_vendor_metadata(url)
    return jsonify({"preview": body})


@app.route("/expenses/import-xml", methods=["POST"])
def import_expense_xml():
    xml_body = request.get_data(as_text=True)
    parsed = utils.parse_expense_xml(xml_body)
    return jsonify(parsed)


if __name__ == "__main__":
    database.init_db()
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
