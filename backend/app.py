import io, os, time, collections, bcrypt, mysql.connector
from contextlib import contextmanager
from flask import Flask, request, jsonify, send_file
from flask_jwt_extended import *
from dotenv import load_dotenv
from werkzeug.exceptions import HTTPException
import engine

load_dotenv()
app = Flask(__name__)
app.config.update(JWT_SECRET_KEY=os.environ["JWT_SECRET_KEY"], JWT_TOKEN_LOCATION=["cookies"], JWT_COOKIE_SECURE=os.getenv("COOKIE_SECURE") == "1", JWT_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=10 * 1024 * 1024)
JWTManager(app)
hits = collections.defaultdict(list)

@contextmanager
def db():
    c = mysql.connector.connect(host=os.getenv("DB_HOST", "localhost"), user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"], database="privacyguard")
    cur = c.cursor(dictionary=True)
    try:
        yield cur; c.commit()
    except Exception:
        c.rollback(); raise
    finally: c.close()

def query(sql, args=()):
    with db() as cur:
        cur.execute(sql, args); return cur.fetchall()

def err(msg, code=400): return jsonify(error=msg), code

@app.before_request
def limit():
    if request.path in ("/api/auth/login", "/api/scans/analyze"):
        key = (request.remote_addr, request.path)
        hits[key] = [t for t in hits[key] if time.time() - t < 60]
        if len(hits[key]) >= 10: return err("Too many attempts. Wait a minute.", 429)
        hits[key].append(time.time())

@app.after_request
def headers(r):
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cache-Control": "no-store"})
    return r

@app.errorhandler(Exception)
def fail(e):
    if isinstance(e, HTTPException): return err(e.description, e.code)
    app.logger.error("Request failed: %s", type(e).__name__)  # never log document content
    return err("Something went wrong on the server.", 500)

def signed_in(user):
    r = jsonify(user=user)
    set_access_cookies(r, create_access_token(identity=str(user["id"])))
    return r

@app.post("/api/auth/register")
def register():
    d = request.get_json(silent=True) or {}
    name, email, pw = (str(d.get(k, "")).strip() for k in ("full_name", "email", "password"))
    if not name or "@" not in email or not 8 <= len(pw.encode()) <= 72: return err("Enter a name, a valid email and a password of 8 to 72 characters.")
    try:
        with db() as cur:
            cur.execute("INSERT INTO users(full_name,email,password_hash) VALUES(%s,%s,%s)", (name, email.lower(), bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()))
            uid = cur.lastrowid
    except mysql.connector.IntegrityError: return err("That email is already registered.", 409)
    return signed_in(dict(id=uid, full_name=name))

@app.post("/api/auth/login")
def login():
    d = request.get_json(silent=True) or {}
    rows = query("SELECT * FROM users WHERE email=%s", (str(d.get("email", "")).strip().lower(),))
    pw = str(d.get("password", "")).encode()
    if not rows or len(pw) > 72 or not bcrypt.checkpw(pw, rows[0]["password_hash"].encode()): return err("Email or password is incorrect.", 401)
    return signed_in(dict(id=rows[0]["id"], full_name=rows[0]["full_name"]))

@app.post("/api/auth/logout")
def logout():
    r = jsonify(ok=True); unset_jwt_cookies(r); return r

@app.get("/api/auth/me")
@jwt_required()
def me():
    rows = query("SELECT id,full_name,email,created_at FROM users WHERE id=%s", (get_jwt_identity(),))
    return jsonify(user=rows[0]) if rows else err("Account not found.", 401)

def read_upload():
    f = request.files.get("file")
    ext = f.filename.rsplit(".", 1)[-1].lower() if f else ""
    if ext not in ("pdf", "docx", "txt", "png", "jpg", "jpeg"): raise ValueError("Choose a PDF, DOCX, TXT, PNG or JPG file.")
    data = f.read()  # held in memory; originals are not retained
    try: text, scanned = engine.extract(data, ext)
    except ValueError: raise
    except Exception: raise ValueError("The file could not be read. It may be corrupted.")
    if len(text) > 200_000: raise ValueError("The document is too long.")
    return f.filename, ext, data, text

def owned(sid):
    rows = query("SELECT * FROM scans WHERE id=%s AND user_id=%s", (sid, get_jwt_identity()))
    if not rows: return None
    s = rows[0]
    s["findings"] = query("SELECT * FROM detected_data WHERE scan_id=%s ORDER BY start_offset", (sid,))
    s["recommendations"] = query("SELECT * FROM recommendations WHERE scan_id=%s", (sid,))
    return s

@app.post("/api/scans/analyze")
@jwt_required()
def analyze():
    context = request.form.get("context")
    if context not in engine.CONTEXT: return err("Choose where you will share this.")
    try: name, ext, _, text = read_upload()
    except ValueError as e: return err(str(e))
    findings = engine.detect(text)
    score, level, recs = engine.analyze(findings, context)
    with db() as cur:
        cur.execute("INSERT INTO scans(user_id,document_name,document_type,sharing_context,risk_score,risk_level,scan_status) VALUES(%s,%s,%s,%s,%s,%s,'completed')", (get_jwt_identity(), f"Document.{ext}", ext, context, score, level))
        sid = cur.lastrowid
        ids = {}
        for f in findings:
            cur.execute("INSERT INTO detected_data(scan_id,category,masked_value,confidence,sensitivity_level,risk_level,start_offset,end_offset) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)", (sid, f["category"], f["masked"], f["confidence"], f["sensitivity"], f["risk"], f["start"], f["end"]))
            ids.setdefault(f["category"], cur.lastrowid)
        for r in recs:
            cur.execute("INSERT INTO recommendations(scan_id,detected_data_id,recommendation_text,priority) VALUES(%s,%s,%s,%s)", (sid, ids.get(r["category"]), r["text"], r["priority"]))
    return jsonify(scan_id=sid)

@app.get("/api/scans/<int:sid>/results")
@jwt_required()
def results(sid):
    s = owned(sid)
    return jsonify(s) if s else err("Scan not found.", 404)

@app.post("/api/scans/<int:sid>/redact")
@jwt_required()
def redact(sid):
    s = owned(sid)
    if not s: return err("Scan not found.", 404)
    picked = set(request.form.getlist("ids", type=int))
    chosen = [dict(start=f["start_offset"], end=f["end_offset"]) for f in s["findings"] if f["id"] in picked]
    if not chosen: return err("Select at least one finding.")
    try:
        _, ext, data, text = read_upload()
        fresh = {(f["start"], f["end"]) for f in engine.detect(text)}
        if ext != s["document_type"] or any((c["start"], c["end"]) not in fresh for c in chosen): return err("That is not the file you scanned.")
        out = engine.redact(data, ext, text, chosen)
    except ValueError as e: return err(str(e), 422)
    return send_file(io.BytesIO(out), as_attachment=True, download_name=f"protected.{ext}")

@app.get("/api/history")
@jwt_required()
def history():
    return jsonify(query("SELECT * FROM scans WHERE user_id=%s ORDER BY created_at DESC", (get_jwt_identity(),)))

@app.delete("/api/history/<int:sid>")
@jwt_required()
def delete(sid):
    with db() as cur:
        cur.execute("DELETE FROM scans WHERE id=%s AND user_id=%s", (sid, get_jwt_identity()))
        found = cur.rowcount
    return jsonify(ok=True) if found else err("Scan not found.", 404)
