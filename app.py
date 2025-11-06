# app.py
import os, json, hmac, hashlib, sqlite3, io, datetime
from flask import Flask, render_template, request, redirect, url_for, send_file, flash, session, jsonify
from config import DB_PATH, HMAC_SECRET, DATA_DIR
from werkzeug.security import check_password_hash
import qrcode
from PIL import Image, ImageDraw, ImageFont
try:
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A6
    HAVE_REPORTLAB = True
except Exception:
    HAVE_REPORTLAB = False

app = Flask(__name__)
app.secret_key = os.urandom(24)

EVENT_NAME = "Conferência Caminhando Com Deus"

def db_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def sign_ticket(ticket_id: str) -> str:
    return hmac.new(HMAC_SECRET, ticket_id.encode('utf-8'), hashlib.sha256).hexdigest()

def make_payload(ticket_id):
    sig = sign_ticket(ticket_id)
    return json.dumps({"event": EVENT_NAME, "ticket_id": ticket_id, "sig": sig}, separators=(',',':'))

def create_ticket_image(ticket_id, name=None):
    payload = make_payload(ticket_id)
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(payload)
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="black", back_color="white").convert("RGB")

    hero_path = os.path.join("static", "img", "hero.png")
    if os.path.exists(hero_path):
        hero = Image.open(hero_path).convert("RGB")
        card_w, card_h = 600, 900
        try:
            hero = hero.resize((card_w, int(card_h*0.5)))
        except Exception:
            hero = hero
    else:
        hero = Image.new("RGB", (600, 450), (20,20,20))

    card = Image.new("RGB", (600, 900), (10,10,10))
    card.paste(hero, (0, int(900*0.05)))
    qr_size = 220
    qr_img = qr_img.resize((qr_size, qr_size))
    card.paste(qr_img, (30, 900 - qr_size - 30))

    draw = ImageDraw.Draw(card)
    try:
        font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
        ftitle = ImageFont.truetype(font_path, 28)
        fsmall = ImageFont.truetype(font_path, 18)
    except Exception:
        ftitle = ImageFont.load_default()
        fsmall = ImageFont.load_default()

    draw.text((280, 900 - 120), f"N.º: {ticket_id[:8]}", font=fsmall, fill=(255,215,130))
    if name:
        draw.text((280, 900 - 90), f"Nome: {name}", font=fsmall, fill=(255,255,255))

    out_path = os.path.join(DATA_DIR, f"{ticket_id}.png")
    card.save(out_path)
    return out_path, payload

@app.route("/")
def index():
    return render_template("index.html", event_name=EVENT_NAME)

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip()
        phone = request.form.get("phone","").strip()
        if not name or not email:
            flash("Nome e email obrigatórios.", "danger")
            return redirect(url_for("register"))
        ticket_id = hashlib.sha1((name+email+str(datetime.datetime.utcnow())).encode()).hexdigest()
        signature = sign_ticket(ticket_id)
        created_at = datetime.datetime.utcnow().isoformat()
        conn = db_conn()
        c = conn.cursor()
        c.execute("INSERT INTO tickets (ticket_id, name, email, phone, signature, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  (ticket_id, name, email, phone, signature, created_at, "available"))
        conn.commit()
        conn.close()

        img_path, payload = create_ticket_image(ticket_id, name=name)
        return render_template("ticket.html", ticket_id=ticket_id, payload=payload, img_url=url_for("static", filename=f"tickets/{ticket_id}.png"))
    return render_template("register.html", event_name=EVENT_NAME)

@app.route("/download/<ticket_id>")
def download_ticket(ticket_id):
    file_path = os.path.join(DATA_DIR, f"{ticket_id}.png")
    if not os.path.exists(file_path):
        return "Ficheiro não encontrado", 404
    return send_file(file_path, as_attachment=True, download_name=f"ticket_{ticket_id}.png")

@app.route("/api/verify", methods=["POST"])
def api_verify():
    data = request.get_json(force=True)
    ticket_id = data.get("ticket_id")
    sig = data.get("sig")
    if not ticket_id or not sig:
        return jsonify(ok=False, message="Payload inválido"), 400
    expected = sign_ticket(ticket_id)
    if not hmac.compare_digest(expected, sig):
        return jsonify(ok=False, message="Assinatura inválida"), 200
    conn = db_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM tickets WHERE ticket_id=?", (ticket_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, message="Bilhete não existe"), 200
    if row["status"] == "used":
        conn.close()
        return jsonify(ok=False, message="Bilhete já utilizado"), 200
    c.execute("UPDATE tickets SET status=? WHERE ticket_id=?", ("used", ticket_id))
    conn.commit()
    conn.close()
    return jsonify(ok=True, message=f"VÁLIDO — marcado USED (#{ticket_id[:8]})"), 200

# ADMIN
@app.route("/admin/login", methods=["GET","POST"])
def admin_login():
    if request.method == "POST":
        user = request.form.get("username")
        pw = request.form.get("password")
        conn = db_conn()
        c = conn.cursor()
        c.execute("SELECT * FROM admin WHERE username=?", (user,))
        row = c.fetchone()
        conn.close()
        if row and check_password_hash(row["password_hash"], pw):
            session["admin_logged"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Credenciais inválidas", "danger")
    return render_template("admin_login.html")

@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_logged", None)
    return redirect(url_for("index"))

def admin_required(func):
    from functools import wraps
    @wraps(func)
    def wrapper(*a, **kw):
        if not session.get("admin_logged"):
            return redirect(url_for("admin_login"))
        return func(*a, **kw)
    return wrapper

@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = db_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM tickets ORDER BY created_at DESC")
    tickets = c.fetchall()
    conn.close()
    return render_template("admin_dashboard.html", tickets=tickets)

@app.route("/admin/generate", methods=["POST"])
@admin_required
def admin_generate():
    n = int(request.form.get("n", "10"))
    conn = db_conn()
    c = conn.cursor()
    created = []
    for _ in range(n):
        ticket_id = hashlib.sha1(os.urandom(32)).hexdigest()
        sig = sign_ticket(ticket_id)
        created_at = datetime.datetime.utcnow().isoformat()
        c.execute("INSERT INTO tickets (ticket_id, name, email, phone, signature, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  (ticket_id, "", "", "", sig, created_at, "available"))
        create_ticket_image(ticket_id, name=None)
        created.append(ticket_id)
    conn.commit()
    conn.close()
    flash(f"{len(created)} bilhetes gerados.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/mark/<ticket_id>/<action>")
@admin_required
def admin_mark(ticket_id, action):
    if action not in ("used","available","cancelled"):
        flash("Ação inválida", "danger")
        return redirect(url_for("admin_dashboard"))
    conn = db_conn()
    c = conn.cursor()
    c.execute("UPDATE tickets SET status=? WHERE ticket_id=?", (action, ticket_id))
    conn.commit()
    conn.close()
    flash("Estado atualizado.", "success")
    return redirect(url_for("admin_dashboard"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
