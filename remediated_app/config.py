import os
import secrets

# Load secrets from environment; generate ephemeral fallback only for local dev.
SECRET_KEY = os.environ.get("PORTAL_SECRET_KEY") or secrets.token_hex(32)
ADMIN_API_TOKEN = os.environ.get("PORTAL_ADMIN_API_TOKEN")
DATABASE_PATH = os.environ.get(
    "PORTAL_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "portal.db"),
)
UPLOAD_DIR = os.path.realpath(
    os.environ.get(
        "PORTAL_UPLOAD_DIR",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"),
    )
)
EXPORT_BASE_DIR = os.path.realpath(
    os.environ.get(
        "PORTAL_EXPORT_DIR",
        UPLOAD_DIR,
    )
)
ALLOWED_EXPORT_SUBDIRS = frozenset({"."})
ALLOWED_VENDOR_HOSTS = frozenset({"api.northgate-vendors.example", "vendors.northgate-ops.local"})
DEBUG = False
HOST = os.environ.get("PORTAL_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORTAL_PORT", "5051"))
SESSION_COOKIE_SECURE = os.environ.get("PORTAL_COOKIE_SECURE", "true").lower() == "true"
