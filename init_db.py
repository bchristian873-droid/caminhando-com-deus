# init_db.py
import sqlite3
from config import DB_PATH, ADMIN_USERNAME, ADMIN_PASSWORD
from werkzeug.security import generate_password_hash

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id TEXT UNIQUE,
        name TEXT,
        email TEXT,
        phone TEXT,
        signature TEXT,
        created_at TEXT,
        status TEXT
    )
    ''')
    c.execute('''
    CREATE TABLE IF NOT EXISTS admin (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT
    )
    ''')
    c.execute("SELECT COUNT(*) FROM admin")
    if c.fetchone()[0] == 0:
        pw_hash = generate_password_hash(ADMIN_PASSWORD)
        c.execute("INSERT INTO admin (username, password_hash) VALUES (?, ?)", (ADMIN_USERNAME, pw_hash))
        print(f"Admin criado: {ADMIN_USERNAME} (altera a password imediatamente!)")
    conn.commit()
    conn.close()
    print("DB inicializada em", DB_PATH)

if __name__ == "__main__":
    init_db()
