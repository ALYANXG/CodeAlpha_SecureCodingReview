import os

# Intentionally vulnerable configuration used for static analysis audit training.
SECRET_KEY = "portal-dev-secret-2026-do-not-change"
ADMIN_API_TOKEN = "sk_internal_9f8a7b6c5d4e3f2a1b0c"
DATABASE_PATH = os.path.join(os.path.dirname(__file__), "portal.db")
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
DEBUG = True
HOST = "0.0.0.0"
PORT = 5050
