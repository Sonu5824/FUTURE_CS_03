# app.py
import os
import base64
import sqlite3
from flask import Flask, request, jsonify, send_file, abort, render_template, redirect, url_for, flash
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from io import BytesIO
from datetime import datetime

# ---------- CONFIG ----------
MASTER_KEY_B64 = os.environ.get("MASTER_KEY_B64")  # REQUIRED: base64 of 32 bytes
API_TOKEN = os.environ.get("API_TOKEN", "changeme-token")
STORAGE_DIR = os.environ.get("STORAGE_DIR", "./storage")
DB_PATH = os.environ.get("DB_PATH", "./files.db")
MAX_FILE_SIZE = int(os.environ.get("MAX_FILE_SIZE", 50 * 1024 * 1024))  # 50MB default
ALLOWED_EXT = None  # set to list like {'pdf','png'} to restrict

# ---------- VALIDATE ----------
if not MASTER_KEY_B64:
    raise SystemExit("Missing MASTER_KEY_B64 env var (base64-encoded 32 bytes). Generate with the README instructions.")

MASTER_KEY = base64.b64decode(MASTER_KEY_B64)
if len(MASTER_KEY) != 32:
    raise SystemExit("MASTER_KEY_B64 must decode to 32 bytes (256-bit)")

os.makedirs(STORAGE_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", os.urandom(24))
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# ---------- DB ----------
def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS files(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            stored_name TEXT,
            mimetype TEXT,
            nonce BLOB,
            tag BLOB,
            size INTEGER,
            uploaded_at TEXT
        )""")
init_db()

# ---------- AUTH ----------
def check_auth_ui():
    # UI uses a simple token in cookie or header; for lab we'll accept a query on first visit
    token = request.cookies.get("token") or request.args.get("token","")
    return token == API_TOKEN

# ---------- AES-GCM helpers ----------
def encrypt_bytes(plaintext: bytes):
    nonce = get_random_bytes(12)  # 96-bit nonce for GCM
    cipher = AES.new(MASTER_KEY, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce, ct, tag

def decrypt_bytes(nonce: bytes, ct: bytes, tag: bytes):
    cipher = AES.new(MASTER_KEY, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

# ---------- ROUTES ----------
@app.route("/", methods=["GET", "POST"])
def index():
    # simple token pass-through: if not authenticated, show small token input
    if not check_auth_ui():
        if request.method == "POST":
            token = request.form.get("token","")
            if token == API_TOKEN:
                resp = redirect(url_for('index'))
                resp.set_cookie("token", token, httponly=True, samesite="Lax")
                return resp
            else:
                flash("Invalid token", "danger")
        return render_template("index.html", files=[], auth_required=True)

    if request.method == "POST":
        # upload handling
        if 'file' not in request.files:
            flash("No file part", "danger")
            return redirect(url_for('index'))
        f = request.files['file']
        filename = secure_filename(f.filename)
        if filename == "":
            flash("Invalid filename", "danger")
            return redirect(url_for('index'))
        # optional extension check
        if ALLOWED_EXT:
            ext = filename.rsplit('.',1)[-1].lower()
            if ext not in ALLOWED_EXT:
                flash("File type not allowed", "danger")
                return redirect(url_for('index'))

        data = f.read()
        if not data:
            flash("Empty file", "warning")
            return redirect(url_for('index'))

        nonce, ciphertext, tag = encrypt_bytes(data)
        stored_name = base64.urlsafe_b64encode(get_random_bytes(12)).decode('utf-8')
        stored_path = os.path.join(STORAGE_DIR, stored_name)
        with open(stored_path, "wb") as fh:
            fh.write(ciphertext)

        uploaded_at = datetime.utcnow().isoformat() + 'Z'
        with sqlite3.connect(DB_PATH) as conn:
            cur = conn.cursor()
            cur.execute("INSERT INTO files(filename, stored_name, mimetype, nonce, tag, size, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (filename, stored_name, f.mimetype, nonce, tag, len(ciphertext), uploaded_at))
            fid = cur.lastrowid
            conn.commit()
        flash(f"Uploaded {filename} (id={fid})", "success")
        return redirect(url_for('index'))

    # GET: list files
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, filename, mimetype, size, uploaded_at FROM files ORDER BY uploaded_at DESC")
        rows = cur.fetchall()
    file_list = [{"id":r[0],"filename":r[1],"mimetype":r[2],"size":r[3],"uploaded_at":r[4]} for r in rows]
    return render_template("index.html", files=file_list, auth_required=False)

@app.route("/download/<int:file_id>", methods=["GET"])
def download(file_id):
    if not check_auth_ui():
        abort(401)
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("SELECT filename, stored_name, mimetype, nonce, tag FROM files WHERE id = ?", (file_id,))
        row = cur.fetchone()
    if not row:
        flash("File not found", "danger")
        return redirect(url_for('index'))
    filename, stored_name, mimetype, nonce, tag = row
    stored_path = os.path.join(STORAGE_DIR, stored_name)
    if not os.path.exists(stored_path):
        flash("Stored file missing", "danger")
        return redirect(url_for('index'))
    with open(stored_path, "rb") as fh:
        ciphertext = fh.read()
    try:
        plaintext = decrypt_bytes(nonce, ciphertext, tag)
    except Exception as e:
        flash("Decryption failed", "danger")
        return redirect(url_for('index'))
    return send_file(BytesIO(plaintext), as_attachment=True, download_name=filename, mimetype=mimetype)

@app.route("/delete/<int:file_id>", methods=["POST"])
def delete_file(file_id):
    if not check_auth_ui():
        abort(401)
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("SELECT stored_name FROM files WHERE id = ?", (file_id,))
        row = cur.fetchone()
        if not row:
            flash("File not found", "warning")
            return redirect(url_for('index'))
        stored_name = row[0]
        cur.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()
    stored_path = os.path.join(STORAGE_DIR, stored_name)
    try:
        os.remove(stored_path)
    except FileNotFoundError:
        pass
    flash(f"Deleted file id={file_id}", "info")
    return redirect(url_for('index'))

# small API endpoints (optional, token-based)
@app.route("/api/list", methods=["GET"])
def api_list():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer ") or auth.split(" ",1)[1] != API_TOKEN:
        return jsonify({"error":"unauthorized"}), 401
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, filename, mimetype, size, uploaded_at FROM files ORDER BY uploaded_at DESC")
        rows = cur.fetchall()
    files = [{"id":r[0],"filename":r[1],"mimetype":r[2],"size":r[3],"uploaded_at":r[4]} for r in rows]
    return jsonify(files)

if __name__ == "__main__":
    # default: run with HTTPS if certs exist
    cert = "cert.pem"
    key = "key.pem"
    if os.path.exists(cert) and os.path.exists(key):
        app.run(host="0.0.0.0", port=5000, ssl_context=(cert,key))
    else:
        app.run(host="0.0.0.0", port=5000, debug=False)
