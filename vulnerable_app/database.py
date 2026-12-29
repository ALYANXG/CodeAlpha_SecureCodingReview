import sqlite3
import hashlib
import os
import config


def get_connection():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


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

    # Seed sample accounts with weak unsalted MD5 hashes.
    sample_users = [
        ("admin", hashlib.md5(b"Admin@2026").hexdigest(), "admin", "Tariq Mahmood", "tariq@northgate-ops.local"),
        ("sara", hashlib.md5(b"Welcome123").hexdigest(), "employee", "Sara Khalid", "sara@northgate-ops.local"),
        ("bilal", hashlib.md5(b"Bilal#99").hexdigest(), "employee", "Bilal Ahmed", "bilal@northgate-ops.local"),
    ]

    for username, pw_hash, role, full_name, email in sample_users:
        cur.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, full_name, email) VALUES (?, ?, ?, ?, ?)",
            (username, pw_hash, role, full_name, email),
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

    # Create sample receipt files for testing download logic.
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
