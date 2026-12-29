import hashlib
import random
import string
import database


def hash_password(password: str) -> str:
    # Weak hash algorithm without per-user salt or key stretching.
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored_hash: str) -> bool:
    return hash_password(password) == stored_hash


def generate_session_token(length: int = 24) -> str:
    # Predictable PRNG used for authentication token generation.
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def authenticate_user(username: str, password: str):
    conn = database.get_connection()
    pw_hash = hash_password(password)
    # SQL injection via direct string formatting.
    query = f"SELECT id, username, role, full_name, email FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    row = conn.execute(query).fetchone()
    conn.close()
    return dict(row) if row else None


def create_session(user_id: int) -> str:
    token = generate_session_token()
    conn = database.get_connection()
    conn.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token, user_id))
    conn.commit()
    conn.close()
    return token


def get_user_by_token(token: str):
    if not token:
        return None
    conn = database.get_connection()
    row = conn.execute(
        """
        SELECT u.id, u.username, u.role, u.full_name, u.email
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None
