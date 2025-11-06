import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "static", "tickets")
os.makedirs(DATA_DIR, exist_ok=True)

SECRET_KEY_FILE = os.path.join(BASE_DIR, "secret.key")
if os.path.exists(SECRET_KEY_FILE):
    with open(SECRET_KEY_FILE, "r", encoding="utf-8") as f:
        HMAC_SECRET = f.read().strip().encode("utf-8")
else:
    import secrets
    s = secrets.token_urlsafe(64)
    with open(SECRET_KEY_FILE, "w", encoding="utf-8") as f:
        f.write(s)
    HMAC_SECRET = s.encode("utf-8")

ADMIN_USERNAME = os.environ.get("TICKET_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("TICKET_ADMIN_PW", "Deusama1")

DB_PATH = os.path.join(BASE_DIR, "tickets.db")
