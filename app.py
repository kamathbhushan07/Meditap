"""
MediTap - RFID Patient Health Record Management System
Flask + SQLite server. Talks to the browser (doctors) and to the ESP32 (card reader).

Run:  python app.py
"""
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("PHR_DB", os.path.join(BASE_DIR, "phr.db"))
# Shared secret between the ESP32 and this server. CHANGE IT (and in the .ino).
DEVICE_KEY = os.environ.get("PHR_DEVICE_KEY", "change-this-device-key")

IST = timezone(timedelta(hours=5, minutes=30))   # India has no daylight saving
TIME_FMT = "%Y-%m-%d %H:%M:%S"

SCAN_WINDOW = 20        # seconds a card tap stays "fresh" for the browser to pick up
ENROLL_WINDOW = 60      # seconds an unknown card stays available for enrolment
PIN_STEP_WINDOW = 60    # seconds allowed between card tap and PIN entry
IDLE_MINUTES = 15       # auto sign-out after this much inactivity
MAX_FAILED = 5          # wrong passwords/PINs before the account locks
LOCK_MINUTES = 5

BLOOD_GROUPS = ["", "A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"]
GENDERS = ["", "Female", "Male", "Other"]


def load_secret():
    env = os.environ.get("PHR_SECRET_KEY")
    if env:
        return env
    path = os.path.join(os.path.dirname(DB_PATH), "secret.key")
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as f:
        f.write(key)
    return key


app = Flask(__name__)
app.secret_key = load_secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','doctor')),
    password_hash TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    card_uid TEXT UNIQUE,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    age INTEGER,
    gender TEXT,
    blood_group TEXT,
    phone TEXT,
    allergies TEXT,
    card_uid TEXT UNIQUE,
    created_by TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    kind TEXT NOT NULL DEFAULT 'note',          -- 'note' (doctor) or 'vitals' (device)
    author TEXT NOT NULL,
    diagnosis TEXT,
    notes TEXT,
    prescription TEXT,
    temperature REAL,
    pulse INTEGER,
    spo2 INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT,
    updated_by TEXT
);
CREATE TABLE IF NOT EXISTS record_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL REFERENCES records(id),
    saved_at TEXT NOT NULL,
    saved_by TEXT NOT NULL,
    snapshot TEXT NOT NULL                      -- JSON of the row BEFORE the edit
);
CREATE TABLE IF NOT EXISTS scan_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    kind TEXT NOT NULL,                         -- staff | patient | unknown
    ref_id INTEGER,
    created_at TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    ip TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""


def now_str():
    return datetime.now(IST).strftime(TIME_FMT)


def ago_str(seconds):
    return (datetime.now(IST) - timedelta(seconds=seconds)).strftime(TIME_FMT)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_secret(value):
    return generate_password_hash(value, method="pbkdf2:sha256")


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        t = now_str()
        admin_pw = os.environ.get("PHR_ADMIN_PASSWORD", "admin123")
        db.execute(
            "INSERT INTO users(username,full_name,role,password_hash,pin_hash,created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("admin", "System Admin", "admin", hash_secret(admin_pw), hash_secret("0000"), t))
        db.execute(
            "INSERT INTO users(username,full_name,role,password_hash,pin_hash,created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("drrao", "Dr. Rao", "doctor", hash_secret("doctor123"), hash_secret("1234"), t))
        for name, age, gender, bg, phone, allergy in [
            ("Asha Kumar", 34, "Female", "B+", "9876500001", "Penicillin"),
            ("Ravi Singh", 52, "Male", "O+", "9876500002", "None known"),
        ]:
            db.execute(
                "INSERT INTO patients(full_name,age,gender,blood_group,phone,allergies,created_by,created_at) "
                "VALUES (?,?,?,?,?,?,?,?)", (name, age, gender, bg, phone, allergy, "system", t))
        write_log(db, "system", "SYSTEM_SEEDED", "database", "default admin, doctor and 2 demo patients created", "")
    db.commit()
    db.close()


# ----------------------------------------------------------------------------
# Tamper-evident audit log (each row carries the hash of the previous row)
# ----------------------------------------------------------------------------
_log_lock = threading.Lock()


def compute_hash(prev, ts, actor, action, target, details, ip):
    payload = "|".join([prev, ts, actor, action, target or "", details or "", ip or ""])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def write_log(db, actor, action, target="", details="", ip=""):
    with _log_lock:
        row = db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "GENESIS"
        ts = now_str()
        h = compute_hash(prev, ts, actor, action, target, details, ip)
        db.execute(
            "INSERT INTO audit_log(ts,actor,action,target,details,ip,prev_hash,hash) "
            "VALUES (?,?,?,?,?,?,?,?)", (ts, actor, action, target, details, ip, prev, h))
        db.commit()   # also commits whatever change the caller just made, so data + log are atomic


def log_event(action, target="", details="", actor=None):
    write_log(get_db(), actor or actor_name(), action, target, details, request.remote_addr or "")


def verify_chain(db):
    prev = "GENESIS"
    for r in db.execute("SELECT * FROM audit_log ORDER BY id"):
        if r["prev_hash"] != prev:
            return False, r["id"], "chain link broken (a row before this one was removed or changed)"
        expect = compute_hash(r["prev_hash"], r["ts"], r["actor"], r["action"],
                              r["target"], r["details"], r["ip"])
        if expect != r["hash"]:
            return False, r["id"], "row contents were altered"
        prev = r["hash"]
    return True, None, ""


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def norm_uid(s):
    return "".join(c for c in (s or "").upper() if c in "0123456789ABCDEF")


def clean(s, maxlen=200):
    return (s or "").strip()[:maxlen]


def parse_int(s, lo, hi):
    try:
        v = int(str(s).strip())
    except (TypeError, ValueError):
        return None
    return v if lo <= v <= hi else None


def parse_float(s, lo, hi):
    try:
        v = float(str(s).strip())
    except (TypeError, ValueError):
        return None
    return round(v, 1) if lo <= v <= hi else None


def find_card_owner(db, uid):
    row = db.execute("SELECT * FROM users WHERE card_uid=?", (uid,)).fetchone()
    if row:
        return "staff", row
    row = db.execute("SELECT * FROM patients WHERE card_uid=?", (uid,)).fetchone()
    if row:
        return "patient", row
    return None


def device_json(data, status=200):
    return Response(json.dumps(data, separators=(",", ":")), status=status, mimetype="application/json")


def device_safe_name(name):
    """Names are shown on the OLED, so keep them plain ASCII."""
    return re.sub(r"[^A-Za-z0-9 .\-]", "", name)[:20]


# ----------------------------------------------------------------------------
# Sessions, CSRF, access control
# ----------------------------------------------------------------------------
POLL_ENDPOINTS = {"poll_card_login", "poll_patient_scan", "last_unknown_card"}


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def current_user():
    if "_user" in g:
        return g._user
    g._user = None
    uid = session.get("user_id")
    if not uid:
        return None
    row = get_db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    if row is None:
        session.clear()
        return None
    if time.time() - session.get("last_active", 0) > IDLE_MINUTES * 60:
        log_event("SESSION_TIMEOUT", target=row["username"],
                  actor=f'{row["full_name"]} ({row["username"]})')
        session.clear()
        return None
    g._user = row
    return row


def actor_name():
    u = current_user()
    return f'{u["full_name"]} ({u["username"]})' if u else "anonymous"


@app.context_processor
def inject_user():
    return {"user": current_user()}


@app.before_request
def before_request():
    if request.method == "POST" and not request.path.startswith("/api/device/"):
        token = request.form.get("csrf_token", "")
        if not token or not hmac.compare_digest(token, session.get("csrf", "")):
            flash("Your session expired or the form was invalid. Please try again.", "error")
            return redirect(url_for("login"))
    # Polling must not keep a session alive forever, normal page use does.
    if request.endpoint not in POLL_ENDPOINTS and session.get("user_id"):
        if current_user():
            session["last_active"] = time.time()


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            u = current_user()
            if not u:
                if request.path.startswith("/api/"):
                    return jsonify(error="login required"), 401
                return redirect(url_for("login"))
            if role and u["role"] != role:
                log_event("ACCESS_DENIED", target=request.path, details=f"needs role={role}")
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, msg="You do not have permission to open this page."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, msg="That page or record does not exist."), 404


# ----------------------------------------------------------------------------
# Login / logout
# ----------------------------------------------------------------------------
def is_locked(u):
    return bool(u["locked_until"] and u["locked_until"] > now_str())


def register_failure(db, u):
    n = u["failed_attempts"] + 1
    if n >= MAX_FAILED:
        until = (datetime.now(IST) + timedelta(minutes=LOCK_MINUTES)).strftime(TIME_FMT)
        db.execute("UPDATE users SET failed_attempts=0, locked_until=? WHERE id=?", (until, u["id"]))
        return True
    db.execute("UPDATE users SET failed_attempts=? WHERE id=?", (n, u["id"]))
    return False


def complete_login(u, method):
    session.clear()
    session["user_id"] = u["id"]
    session["last_active"] = time.time()
    session["csrf"] = secrets.token_hex(16)
    db = get_db()
    db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (u["id"],))
    log_event("LOGIN_SUCCESS", target=u["username"], details=f"method={method}",
              actor=f'{u["full_name"]} ({u["username"]})')


def fail_login(u, username, method, reason):
    db = get_db()
    locked_now = register_failure(db, u) if u else False
    log_event("LOGIN_FAILED", target=username or (u["username"] if u else "?"),
              details=f"method={method}; {reason}", actor="anonymous")
    if locked_now:
        log_event("ACCOUNT_LOCKED", target=u["username"],
                  details=f"{MAX_FAILED} failed attempts; locked {LOCK_MINUTES} min", actor="system")
    return locked_now


@app.route("/")
def index():
    return redirect(url_for("dashboard" if current_user() else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = clean(request.form.get("username"), 50)
        password = request.form.get("password", "")
        db = get_db()
        u = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if u and not u["active"]:
            fail_login(None, username, "password", "account deactivated")
            flash("This account is deactivated.", "error")
        elif u and is_locked(u):
            log_event("LOGIN_BLOCKED", target=username, details="account locked", actor="anonymous")
            flash(f"Account locked after too many attempts. Try again in {LOCK_MINUTES} minutes.", "error")
        elif u and check_password_hash(u["password_hash"], password):
            complete_login(u, "password")
            return redirect(url_for("dashboard"))
        else:
            locked = fail_login(u, username, "password", "wrong username or password")
            flash("Account locked for a few minutes." if locked else "Wrong username or password.", "error")
        return redirect(url_for("login"))
    return render_template("login.html")


@app.get("/api/poll-card-login")
def poll_card_login():
    """Login page polls this. A fresh staff-card tap starts the card+PIN login."""
    db = get_db()
    ev = db.execute(
        "SELECT * FROM scan_events WHERE kind='staff' AND consumed=0 AND created_at>=? "
        "ORDER BY id DESC LIMIT 1", (ago_str(SCAN_WINDOW),)).fetchone()
    if not ev:
        return jsonify(found=False)
    db.execute("UPDATE scan_events SET consumed=1 WHERE kind='staff' AND consumed=0")
    db.commit()
    u = db.execute("SELECT * FROM users WHERE id=? AND active=1", (ev["ref_id"],)).fetchone()
    if not u:
        return jsonify(found=False)
    session["pending_card_user"] = u["id"]
    session["pending_card_time"] = time.time()
    return jsonify(found=True, name=u["full_name"])


@app.post("/login/card")
def login_card():
    uid = session.get("pending_card_user")
    started = session.get("pending_card_time", 0)
    session.pop("pending_card_user", None)
    session.pop("pending_card_time", None)
    if not uid or time.time() - started > PIN_STEP_WINDOW:
        flash("Card tap expired. Tap your card again.", "error")
        return redirect(url_for("login"))
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    if not u:
        flash("Account not available.", "error")
        return redirect(url_for("login"))
    if is_locked(u):
        log_event("LOGIN_BLOCKED", target=u["username"], details="account locked (card)", actor="anonymous")
        flash(f"Account locked. Try again in {LOCK_MINUTES} minutes.", "error")
        return redirect(url_for("login"))
    if check_password_hash(u["pin_hash"], request.form.get("pin", "")):
        complete_login(u, "card+pin")
        return redirect(url_for("dashboard"))
    locked = fail_login(u, u["username"], "card+pin", "wrong PIN")
    flash("Account locked for a few minutes." if locked else "Wrong PIN. Tap your card again to retry.", "error")
    return redirect(url_for("login"))


@app.post("/logout")
@login_required()
def logout():
    log_event("LOGOUT", target=current_user()["username"])
    session.clear()
    flash("Signed out.", "ok")
    return redirect(url_for("login"))


# ----------------------------------------------------------------------------
# Device (ESP32) API - protected by the shared X-Device-Key header
# ----------------------------------------------------------------------------
def device_ok():
    key = request.headers.get("X-Device-Key", "")
    return hmac.compare_digest(key.encode(), DEVICE_KEY.encode())


@app.post("/api/device/scan")
def device_scan():
    if not device_ok():
        log_event("DEVICE_AUTH_FAILED", target="/api/device/scan", actor="unknown-device")
        return device_json({"status": "error", "message": "bad device key"}, 401)
    data = request.get_json(silent=True) or {}
    uid = norm_uid(data.get("uid"))
    actor = f'device:{clean(str(data.get("device_id", "device")), 32)}'
    if len(uid) < 8 or len(uid) > 20:
        return device_json({"status": "error", "message": "bad uid"}, 400)

    db = get_db()
    owner = find_card_owner(db, uid)
    if owner is None:
        db.execute("INSERT INTO scan_events(uid,kind,created_at) VALUES (?,?,?)", (uid, "unknown", now_str()))
        log_event("CARD_SCAN_DENIED", target=f"card {uid}", details="unknown card", actor=actor)
        return device_json({"status": "denied", "kind": "unknown", "name": ""})

    kind, row = owner
    if kind == "staff" and not row["active"]:
        log_event("CARD_SCAN_DENIED", target=f"card {uid}",
                  details=f'deactivated staff card ({row["username"]})', actor=actor)
        return device_json({"status": "denied", "kind": "staff", "name": ""})

    db.execute("INSERT INTO scan_events(uid,kind,ref_id,created_at) VALUES (?,?,?,?)",
               (uid, kind, row["id"], now_str()))
    log_event("CARD_SCAN", target=f'{kind} {row["full_name"]}', details=f"card {uid}", actor=actor)
    return device_json({"status": "granted", "kind": kind, "name": device_safe_name(row["full_name"])})


@app.post("/api/device/vitals")
def device_vitals():
    if not device_ok():
        log_event("DEVICE_AUTH_FAILED", target="/api/device/vitals", actor="unknown-device")
        return device_json({"status": "error", "message": "bad device key"}, 401)
    data = request.get_json(silent=True) or {}
    uid = norm_uid(data.get("uid"))
    actor = f'device:{clean(str(data.get("device_id", "device")), 32)}'
    db = get_db()
    p = db.execute("SELECT * FROM patients WHERE card_uid=?", (uid,)).fetchone()
    if not p:
        log_event("VITALS_REJECTED", target=f"card {uid}", details="not a patient card", actor=actor)
        return device_json({"status": "denied"})
    temp = parse_float(data.get("temperature"), 30, 45) if data.get("temperature") is not None else None
    pulse = parse_int(data.get("pulse"), 20, 250) if data.get("pulse") is not None else None
    spo2 = parse_int(data.get("spo2"), 50, 100) if data.get("spo2") is not None else None
    if temp is None and pulse is None and spo2 is None:
        return device_json({"status": "error", "message": "no valid readings"}, 400)
    cur = db.execute(
        "INSERT INTO records(patient_id,kind,author,temperature,pulse,spo2,created_at) "
        "VALUES (?,?,?,?,?,?,?)", (p["id"], "vitals", actor, temp, pulse, spo2, now_str()))
    log_event("VITALS_RECORDED", target=f'patient #{p["id"]} {p["full_name"]} / record #{cur.lastrowid}',
              details=f"temp={temp} pulse={pulse} spo2={spo2}", actor=actor)
    return device_json({"status": "granted"})


# ----------------------------------------------------------------------------
# Browser-side polling endpoints
# ----------------------------------------------------------------------------
@app.get("/api/poll-patient-scan")
@login_required()
def poll_patient_scan():
    """Dashboard polls this; a fresh patient-card tap opens that patient's record."""
    db = get_db()
    ev = db.execute(
        "SELECT * FROM scan_events WHERE kind='patient' AND consumed=0 AND created_at>=? "
        "ORDER BY id DESC LIMIT 1", (ago_str(SCAN_WINDOW),)).fetchone()
    if not ev:
        return jsonify(found=False)
    db.execute("UPDATE scan_events SET consumed=1 WHERE kind='patient' AND consumed=0")
    db.commit()
    p = db.execute("SELECT id, full_name FROM patients WHERE id=?", (ev["ref_id"],)).fetchone()
    if not p:
        return jsonify(found=False)
    return jsonify(found=True, patient_id=p["id"], name=p["full_name"])


@app.get("/api/last-unknown-card")
@login_required()
def last_unknown_card():
    """Used by the 'use last scanned card' button when registering a new card."""
    ev = get_db().execute(
        "SELECT uid FROM scan_events WHERE kind='unknown' AND created_at>=? ORDER BY id DESC LIMIT 1",
        (ago_str(ENROLL_WINDOW),)).fetchone()
    return jsonify(found=bool(ev), uid=ev["uid"] if ev else "")


# ----------------------------------------------------------------------------
# Patients
# ----------------------------------------------------------------------------
@app.get("/dashboard")
@login_required()
def dashboard():
    q = clean(request.args.get("q"), 60)
    db = get_db()
    if q:
        like = f"%{q}%"
        patients = db.execute(
            "SELECT * FROM patients WHERE full_name LIKE ? OR phone LIKE ? OR CAST(id AS TEXT)=? "
            "ORDER BY full_name", (like, like, q)).fetchall()
    else:
        patients = db.execute("SELECT * FROM patients ORDER BY full_name").fetchall()
    return render_template("dashboard.html", patients=patients, q=q)


def patient_form_values(form):
    return {
        "full_name": clean(form.get("full_name"), 100),
        "age": form.get("age", "").strip(),
        "gender": form.get("gender", ""),
        "blood_group": form.get("blood_group", ""),
        "phone": clean(form.get("phone"), 20),
        "allergies": clean(form.get("allergies"), 200),
        "card_uid": norm_uid(form.get("card_uid")),
    }


@app.route("/patient/new", methods=["GET", "POST"])
@login_required()
def patient_new():
    db = get_db()
    if request.method == "POST":
        f = patient_form_values(request.form)
        errors = []
        if not f["full_name"]:
            errors.append("Name is required.")
        age = parse_int(f["age"], 0, 130) if f["age"] else None
        if f["age"] and age is None:
            errors.append("Age must be a number between 0 and 130.")
        if f["gender"] not in GENDERS or f["blood_group"] not in BLOOD_GROUPS:
            errors.append("Invalid gender or blood group.")
        if f["phone"] and not re.fullmatch(r"[0-9+ \-]{6,20}", f["phone"]):
            errors.append("Phone number looks invalid.")
        if f["card_uid"]:
            if not 8 <= len(f["card_uid"]) <= 20:
                errors.append("Card UID looks invalid.")
            elif find_card_owner(db, f["card_uid"]):
                errors.append("That card is already registered to someone.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("patient_form.html", f=f, genders=GENDERS, groups=BLOOD_GROUPS), 400
        cur = db.execute(
            "INSERT INTO patients(full_name,age,gender,blood_group,phone,allergies,card_uid,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (f["full_name"], age, f["gender"] or None, f["blood_group"] or None, f["phone"] or None,
             f["allergies"] or None, f["card_uid"] or None, current_user()["full_name"], now_str()))
        pid = cur.lastrowid
        log_event("PATIENT_CREATED", target=f'patient #{pid} {f["full_name"]}',
                  details="card linked" if f["card_uid"] else "no card yet")
        flash("Patient registered.", "ok")
        return redirect(url_for("patient_view", pid=pid))
    return render_template("patient_form.html", f={}, genders=GENDERS, groups=BLOOD_GROUPS)


@app.get("/patient/<int:pid>")
@login_required()
def patient_view(pid):
    db = get_db()
    p = db.execute("SELECT * FROM patients WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    via = "card" if request.args.get("via") == "card" else "web"
    log_event("PATIENT_VIEWED", target=f'patient #{pid} {p["full_name"]}', details=f"via={via}")
    records = db.execute("SELECT * FROM records WHERE patient_id=? ORDER BY id DESC", (pid,)).fetchall()
    return render_template("patient.html", p=p, records=records, via=via)


@app.post("/patient/<int:pid>/card")
@login_required()
def patient_assign_card(pid):
    db = get_db()
    p = db.execute("SELECT * FROM patients WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    uid = norm_uid(request.form.get("card_uid"))
    if not 8 <= len(uid) <= 20:
        flash("Card UID looks invalid. Tap the card and use the 'last scanned card' button.", "error")
    elif find_card_owner(db, uid):
        flash("That card is already registered to someone.", "error")
    else:
        db.execute("UPDATE patients SET card_uid=? WHERE id=?", (uid, pid))
        log_event("CARD_ASSIGNED", target=f'patient #{pid} {p["full_name"]}',
                  details=f'old={p["card_uid"] or "none"} new={uid}')
        flash("Card linked to patient.", "ok")
    return redirect(url_for("patient_view", pid=pid))


# ----------------------------------------------------------------------------
# Medical records
# ----------------------------------------------------------------------------
def record_form_values(form):
    def num(name, fn, lo, hi):
        raw = form.get(name, "").strip()
        return (fn(raw, lo, hi) if raw else None), bool(raw)

    temp, temp_given = num("temperature", parse_float, 30, 45)
    pulse, pulse_given = num("pulse", parse_int, 20, 250)
    spo2, spo2_given = num("spo2", parse_int, 50, 100)
    errors = []
    if temp_given and temp is None:
        errors.append("Temperature must be between 30 and 45 °C.")
    if pulse_given and pulse is None:
        errors.append("Pulse must be between 20 and 250 bpm.")
    if spo2_given and spo2 is None:
        errors.append("SpO2 must be between 50 and 100 %.")
    vals = {
        "diagnosis": clean(form.get("diagnosis"), 300) or None,
        "notes": clean(form.get("notes"), 3000) or None,
        "prescription": clean(form.get("prescription"), 1000) or None,
        "temperature": temp, "pulse": pulse, "spo2": spo2,
    }
    return vals, errors


@app.post("/patient/<int:pid>/records")
@login_required()
def record_add(pid):
    db = get_db()
    p = db.execute("SELECT * FROM patients WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    vals, errors = record_form_values(request.form)
    if not any(v is not None for v in vals.values()):
        errors.append("Enter at least one field.")
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for("patient_view", pid=pid))
    cur = db.execute(
        "INSERT INTO records(patient_id,kind,author,diagnosis,notes,prescription,temperature,pulse,spo2,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (pid, "note", current_user()["full_name"], vals["diagnosis"], vals["notes"], vals["prescription"],
         vals["temperature"], vals["pulse"], vals["spo2"], now_str()))
    log_event("RECORD_ADDED", target=f'patient #{pid} {p["full_name"]} / record #{cur.lastrowid}',
              details="diagnosis: " + (vals["diagnosis"] or "-")[:80])
    flash("Record saved.", "ok")
    return redirect(url_for("patient_view", pid=pid))


@app.route("/records/<int:rid>/edit", methods=["GET", "POST"])
@login_required()
def record_edit(rid):
    db = get_db()
    r = db.execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
    if not r:
        abort(404)
    if r["kind"] != "note":
        flash("Device-captured vitals cannot be edited.", "error")
        return redirect(url_for("patient_view", pid=r["patient_id"]))
    p = db.execute("SELECT * FROM patients WHERE id=?", (r["patient_id"],)).fetchone()
    versions = db.execute("SELECT * FROM record_versions WHERE record_id=? ORDER BY id DESC", (rid,)).fetchall()
    if request.method == "POST":
        vals, errors = record_form_values(request.form)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("record_edit.html", r=r, p=p, versions=versions), 400
        changes = []
        for k, new in vals.items():
            if r[k] != new:
                changes.append(f"{k}: '{str(r[k] if r[k] is not None else '')[:60]}' -> "
                               f"'{str(new if new is not None else '')[:60]}'")
        if not changes:
            flash("No changes to save.", "ok")
            return redirect(url_for("patient_view", pid=r["patient_id"]))
        who = current_user()["full_name"]
        db.execute("INSERT INTO record_versions(record_id,saved_at,saved_by,snapshot) VALUES (?,?,?,?)",
                   (rid, now_str(), who, json.dumps(dict(r), default=str)))
        db.execute(
            "UPDATE records SET diagnosis=?, notes=?, prescription=?, temperature=?, pulse=?, spo2=?, "
            "updated_at=?, updated_by=? WHERE id=?",
            (vals["diagnosis"], vals["notes"], vals["prescription"], vals["temperature"], vals["pulse"],
             vals["spo2"], now_str(), who, rid))
        log_event("RECORD_EDITED", target=f'patient #{p["id"]} {p["full_name"]} / record #{rid}',
                  details="; ".join(changes)[:900])
        flash("Record updated. The previous version was kept.", "ok")
        return redirect(url_for("patient_view", pid=r["patient_id"]))
    return render_template("record_edit.html", r=r, p=p, versions=versions)


# ----------------------------------------------------------------------------
# Admin: staff and audit log
# ----------------------------------------------------------------------------
@app.route("/admin/users", methods=["GET", "POST"])
@login_required(role="admin")
def users():
    db = get_db()
    f = {}
    if request.method == "POST":
        f = {k: clean(request.form.get(k), 100) for k in ("username", "full_name", "role")}
        password = request.form.get("password", "")
        pin = request.form.get("pin", "").strip()
        card = norm_uid(request.form.get("card_uid"))
        f["card_uid"] = card
        errors = []
        if not re.fullmatch(r"[a-z0-9_]{3,30}", f["username"]):
            errors.append("Username: 3-30 chars, lowercase letters, digits or underscore.")
        elif db.execute("SELECT 1 FROM users WHERE username=?", (f["username"],)).fetchone():
            errors.append("That username is taken.")
        if not f["full_name"]:
            errors.append("Full name is required.")
        if f["role"] not in ("admin", "doctor"):
            errors.append("Role must be admin or doctor.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if not re.fullmatch(r"[0-9]{4,6}", pin):
            errors.append("PIN must be 4-6 digits.")
        if card:
            if not 8 <= len(card) <= 20:
                errors.append("Card UID looks invalid.")
            elif find_card_owner(db, card):
                errors.append("That card is already registered to someone.")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            db.execute(
                "INSERT INTO users(username,full_name,role,password_hash,pin_hash,card_uid,created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (f["username"], f["full_name"], f["role"], hash_secret(password), hash_secret(pin),
                 card or None, now_str()))
            log_event("USER_CREATED", target=f'{f["username"]} ({f["role"]})',
                      details="card linked" if card else "no card yet")
            flash("Staff account created.", "ok")
            return redirect(url_for("users"))
    staff = db.execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("users.html", staff=staff, f=f, now=now_str())


@app.post("/admin/users/<int:uid>/toggle")
@login_required(role="admin")
def user_toggle(uid):
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        abort(404)
    if u["id"] == current_user()["id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("users"))
    new_state = 0 if u["active"] else 1
    db.execute("UPDATE users SET active=?, failed_attempts=0, locked_until=NULL WHERE id=?", (new_state, uid))
    log_event("USER_ACTIVATED" if new_state else "USER_DEACTIVATED", target=u["username"])
    flash("Account updated.", "ok")
    return redirect(url_for("users"))


def log_query(args):
    where, params = [], []
    action = args.get("action", "").strip()
    q = args.get("q", "").strip()
    if action:
        where.append("action=?")
        params.append(action)
    if q:
        where.append("(actor LIKE ? OR target LIKE ? OR details LIKE ?)")
        params += [f"%{q}%"] * 3
    return (" WHERE " + " AND ".join(where)) if where else "", params


@app.get("/admin/logs")
@login_required(role="admin")
def logs():
    db = get_db()
    page = parse_int(request.args.get("page", "1"), 1, 100000) or 1
    per_page = 100
    clause, params = log_query(request.args)
    total = db.execute("SELECT COUNT(*) FROM audit_log" + clause, params).fetchone()[0]
    rows = db.execute(
        "SELECT * FROM audit_log" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page]).fetchall()
    actions = [r[0] for r in db.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    verdict = None
    if request.args.get("verify"):
        ok, bad_id, why = verify_chain(db)
        verdict = {"ok": ok, "id": bad_id, "why": why}
        log_event("LOG_VERIFIED", details="intact" if ok else f"BROKEN at #{bad_id}")
    else:
        log_event("LOG_VIEWED", details=f"page={page}")
    return render_template("logs.html", rows=rows, actions=actions, total=total, page=page,
                           per_page=per_page, verdict=verdict,
                           q=request.args.get("q", ""), action=request.args.get("action", ""))


@app.get("/admin/logs.csv")
@login_required(role="admin")
def logs_csv():
    clause, params = log_query(request.args)
    rows = get_db().execute("SELECT * FROM audit_log" + clause + " ORDER BY id", params).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "time (IST)", "actor", "action", "target", "details", "ip", "hash"])
    for r in rows:
        w.writerow([r["id"], r["ts"], r["actor"], r["action"], r["target"], r["details"], r["ip"], r["hash"]])
    log_event("LOG_EXPORTED", details=f"{len(rows)} rows")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=audit_log.csv"})


# ----------------------------------------------------------------------------
init_db()


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))      # no packet is sent; this just picks the right interface
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


if __name__ == "__main__":
    db = sqlite3.connect(DB_PATH)
    row = db.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()
    db.close()
    print("\n" + "=" * 64)
    print(" MediTap server running")
    print(f"  Open in browser :  http://localhost:5000")
    print(f"  ESP32 must use  :  http://{lan_ip()}:5000")
    if DEVICE_KEY == "change-this-device-key":
        print("  WARNING: default device key in use - change PHR_DEVICE_KEY (and the .ino)")
    if row and check_password_hash(row[0], "admin123"):
        print("  WARNING: default admin password (admin / admin123) - see README 'Change the default passwords'")
    print("=" * 64 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
