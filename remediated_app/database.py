import os
import sqlite3
import bcrypt
import config


def get_connection():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_initial_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def init_db():
    os.makedirs(config.UPLOAD_DIR, exist_ok=True)
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'employee',
            full_name TEXT NOT NULL,
            email TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            amount REAL NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            receipt_file TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
        """
    )

    # Seed accounts only if empty, using salted bcrypt hashes.
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        sample_users = [
            ("admin", os.environ.get("SEED_ADMIN_PASSWORD", "ChangeMe!Admin2026"), "admin", "Tariq Mahmood", "tariq@northgate-ops.local"),
            ("sara", os.environ.get("SEED_SARA_PASSWORD", "ChangeMe!Sara2026"), "employee", "Sara Khalid", "sara@northgate-ops.local"),
            ("bilal", os.environ.get("SEED_BILAL_PASSWORD", "ChangeMe!Bilal2026"), "employee", "Bilal Ahmed", "bilal@northgate-ops.local"),
        ]
        for username, raw_password, role, full_name, email in sample_users:
            cur.execute(
                "INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)",
                (username, hash_initial_password(raw_password), role, full_name, email),
            )

    cur.execute("SELECT COUNT(*) FROM expenses")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO expenses (user_id, title, amount, category, status, receipt_file) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (2, "Lahore Client Travel", 18500.0, "Travel", "approved", "lahore_travel.txt"),
                (2, "Team Working Lunch", 6400.0, "Meals", "pending", "lunch_receipt.txt"),
                (3, "SSL Cert Renewal", 14200.0, "Software", "pending", "ssl_invoice.txt"),
            ],
        )

    conn.commit()
    conn.close()

    sample_receipts = {
        "lahore_travel.txt": "Receipt #1042\nEmployee: Sara Khalid\nAmount: PKR 18,500\n",
        "lunch_receipt.txt": "Receipt #1049\nEmployee: Sara Khalid\nAmount: PKR 6,400\n",
        "ssl_invoice.txt": "Invoice #2088\nEmployee: Bilal Ahmed\nAmount: PKR 14,200\n",
    }
    for fname, content in sample_receipts.items():
        path = os.path.join(config.UPLOAD_DIR, fname)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
