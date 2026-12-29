import hashlib
import secrets
import bcrypt
import database


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
    except ValueError:
        return False


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def authenticate_user(username: str, password: str):
    if not username or not password:
        return None
    conn = database.get_connection()
    row = conn.execute(
        "SELECT id, username, password_hash, role, full_name, email FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()
    if not row or not verify_password(password, row["password_hash"]):
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "full_name": row["full_name"],
        "email": row["email"],
    }


def create_session(user_id: int) -> str:
    raw_token = generate_session_token()
    token_digest = _hash_session_token(raw_token)
    conn = database.get_connection()
    conn.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token_digest, user_id))
    conn.commit()
    conn.close()
    return raw_token


def get_user_by_token(raw_token: str):
    if not raw_token:
        return None
    token_digest = _hash_session_token(raw_token)
    conn = database.get_connection()
    row = conn.execute(
        """
        SELECT u.id, u.username, u.role, u.full_name, u.email
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token_digest,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None
