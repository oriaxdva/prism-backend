"""PRISM backend - hardened edition.

Слои защиты:
  1) щит запросов: банлист, режим изоляции, rate limit, заголовки
  2) аутентификация: токены (в базе только SHA-256 хэши), idle-таймер, капсуляция сессий
  3) валидация: whitelist типов, регэкспы, карантин инъекций
  4) шифрование: Fernet для содержимого сообщений, имён вложений, вопросов опросов
  5) аудит: security_log, threats, журнал на клиенте
SQL: только параметризованные запросы, ESCAPE в LIKE, без конкатенации строк.
"""
import base64, hashlib, json, os, re, secrets, threading, time, traceback
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, g, send_from_directory, abort
from flask_cors import CORS
import sqlite3
import bcrypt
from cryptography.fernet import Fernet, InvalidToken

from database import DB_PATH, init_db, log_event, log_threat

BASE = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
CORS(app, resources={r"/*": {"origins": ["http://127.0.0.1:5500", "http://localhost:5500"],
     "allow_headers": ["Authorization", "Content-Type"]}})

# ---------- шифрование на диске (ключ = SHA-256 от secret.key) ----------
SECRET_FILE = os.path.join(BASE, "secret.key")
if not os.path.exists(SECRET_FILE):
    with open(SECRET_FILE, "wb") as f:
        f.write(secrets.token_bytes(32))
KEY = base64.urlsafe_b64encode(hashlib.sha256(open(SECRET_FILE, "rb").read()).digest())
fernet = Fernet(KEY)


def enc(text):
    return fernet.encrypt(text.encode("utf-8")).decode("ascii")


def dec(stored):
    if not stored:
        return ""
    if not stored.startswith("gAAAA"):
        return stored  # наследие старых версий - открытый текст
    try:
        return fernet.decrypt(stored.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return "[повреждено]"


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def plus(**kw):
    return (datetime.now() + timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")


class ApiError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.msg = msg
        self.status = status


def bad(msg):
    raise ApiError(msg, 400)


# ---------- режим изоляции (капсуляция) ----------
LOCKDOWN = {"active": False, "reason": "", "started": "", "expires": ""}
LOCK_MINUTES = 5


def get_conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def load_lockdown():
    global LOCKDOWN
    c = get_conn()
    row = c.execute("SELECT value FROM meta WHERE key='lockdown'").fetchone()
    c.close()
    if row:
        try:
            st = json.loads(row[0])
            if st.get("expires", "") > now():
                LOCKDOWN = st
        except Exception:
            pass


def save_lockdown():
    c = get_conn()
    c.execute("INSERT INTO meta(key,value) VALUES('lockdown',?) "
              "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (json.dumps(LOCKDOWN),))
    c.commit(); c.close()


def engage_lockdown(reason, minutes=LOCK_MINUTES, ban_ip=None):
    global LOCKDOWN
    LOCKDOWN = {"active": True, "reason": reason,
                "started": now(), "expires": plus(minutes=minutes)}
    save_lockdown()
    c = get_conn()
    c.execute("DELETE FROM sessions")  # капсуляция: все сессии стёрты
    if ban_ip:
        c.execute("INSERT INTO bans(ip,until,reason) VALUES(?,?,?) "
                  "ON CONFLICT(ip) DO UPDATE SET until=excluded.until, reason=excluded.reason",
                  (ban_ip, plus(minutes=minutes), reason))
    c.commit(); c.close()
    log_event(None, "ISOLATION MODE ENGAGED", "critical", ban_ip or "", reason)
    log_threat(ban_ip or "", "lockdown", reason)


def lift_lockdown():
    global LOCKDOWN
    LOCKDOWN = {"active": False, "reason": "", "started": "", "expires": ""}
    save_lockdown()
    log_event(None, "isolation lifted", "warn")


# ---------- счётчики аномалий и rate limit ----------
_anom, _rl = {}, {}
_lock = threading.Lock()


def bump(kind, key, limit, window_min):
    with _lock:
        d = _anom.setdefault(kind, {})
        t = time.time()
        lst = [x for x in d.get(key, []) if t - x < window_min * 60]
        lst.append(t)
        d[key] = lst
        if len(lst) >= limit:
            d[key] = []
            return True
        return False


def rl(bucket, limit, per_min, ip):
    with _lock:
        k = bucket + "|" + ip
        t = time.time()
        lst = [x for x in _rl.get(k, []) if t - x < per_min * 60]
        if len(lst) >= limit:
            _rl[k] = lst
            return False
        lst.append(t)
        _rl[k] = lst
        return True


def rl_err():
    log_event(None, "rate limit hit", "warn", g.get("ip", ""), request.path)
    return jsonify(ok=False, error="Слишком много запросов, притормози"), 429


# ---------- валидация и карантин инъекций ----------
NICK_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
PASS_RE = re.compile(r"^(?=.*[A-Za-zА-Яа-я])(?=.*\d).{8,}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_\-]+\.(png|jpe?g|gif|webp)$")
COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
EMOJI_OK = {"👍", "❤️", "😂", "😮", "😢", "🔥"}
CT_OK = {"text", "image", "poll", "checklist"}
INJ_RE = re.compile(
    r"(union\s+select|;\s*drop\s+table|;\s*--|/\*|\*/|<script|javascript:|"
    r"onerror\s*=|\.\./|sleep\s*\(|benchmark\s*\(|xp_cmdshell)", re.I)


def clean(s, maxlen=4000):
    if s is None:
        return ""
    if not isinstance(s, str):
        raise ApiError("Некорректный тип данных", 400)
    if INJ_RE.search(s):
        note_injection()
    s = "".join(ch for ch in s if ch == "\n" or ord(ch) >= 32)
    if len(s) > maxlen:
        raise ApiError("Слишком длинное значение", 400)
    return s.strip()


def note_injection():
    ip = g.get("ip", "?")
    log_threat(ip, "injection-attempt", "паттерн во входных данных: " + request.path)
    log_event(None, "injection attempt blocked", "warn", ip, request.path)
    if bump("inj", ip, 5, 10):
        engage_lockdown("множественные попытки инъекций с " + ip, ban_ip=ip)
        raise ApiError("Сервер переведён в режим изоляции", 503)


# ---------- щит запросов ----------
OPEN_PATHS = {"/ping", "/lockdown/status", "/lockdown/unlock", "/register", "/login", "/recover"}


@app.before_request
def shield():
    g.ip = request.remote_addr or "?"
    c = get_conn()
    b = c.execute("SELECT until, reason FROM bans WHERE ip=?", (g.ip,)).fetchone()
    c.close()
    if b and b[0] > now():
        return jsonify(ok=False, error="Доступ заблокирован до " + b[0] + ". Причина: " + b[1]), 403
    if LOCKDOWN["active"] and LOCKDOWN["expires"] <= now():
        lift_lockdown()
    if LOCKDOWN["active"] and request.path not in OPEN_PATHS:
        return jsonify(ok=False, lockdown=True,
                       error="РЕЖИМ ИЗОЛЯЦИИ: сервер закрыт", reason=LOCKDOWN["reason"],
                       until=LOCKDOWN["expires"]), 503


@app.after_request
def armor(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; "
                                               "style-src 'self' 'unsafe-inline'; script-src 'self'")
    resp.headers["X-PRISM-Security"] = "hardened"
    return resp


@app.errorhandler(ApiError)
def api_err(e):
    return jsonify(ok=False, error=e.msg), e.status


@app.errorhandler(404)
def nf(e):
    return jsonify(ok=False, error="Маршрут не найден"), 404


@app.errorhandler(413)
def too_big(e):
    return jsonify(ok=False, error="Слишком большой запрос"), 413


@app.errorhandler(Exception)
def boom(e):
    with open(os.path.join(BASE, "server_errors.log"), "a", encoding="utf-8") as f:
        f.write("[" + now() + "] " + request.path + "\n" + traceback.format_exc() + "\n")
    return jsonify(ok=False, error="Внутренняя ошибка сервера"), 500


# ---------- аутентификация ----------
def deny_token():
    ip = g.get("ip", "?")
    log_threat(ip, "invalid-token", request.path)
    if bump("tokens", ip, 20, 10):
        engage_lockdown("аномальный трафик с " + ip, ban_ip=ip)
    return jsonify(ok=False, error="Требуется вход"), 401


def auth(fn):
    @wraps(fn)
    def w(*a, **kw):
        raw = request.headers.get("Authorization", "")
        tok = raw[7:] if raw.startswith("Bearer ") else raw
        if not tok:
            return deny_token()
        th = hashlib.sha256(tok.encode()).hexdigest()
        c = get_conn()
        s = c.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
        if not s or s["expires_at"] <= now():
            c.close()
            return deny_token()
        u = c.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
        if not u:
            c.close()
            return deny_token()
        it = u["idle_timeout"] or 0
        if it:
            dl = s["idle_deadline"] or ""
            if dl and dl <= now():
                c.execute("DELETE FROM sessions WHERE id=?", (s["id"],))
                c.commit(); c.close()
                return jsonify(ok=False, error="Сессия закрыта: бездействие", idle=True), 401
            c.execute("UPDATE sessions SET idle_deadline=?, expires_at=? WHERE id=?",
                      (plus(minutes=it), plus(days=7), s["id"]))
        else:
            c.execute("UPDATE sessions SET expires_at=? WHERE id=?", (plus(days=7), s["id"]))
        c.commit(); c.close()
        g.user = u["id"]
        g.nick = u["nick"]
        g.user_row = u
        g.token_hash = th
        return fn(*a, **kw)
    return w


# ---------- аккаунты ----------
@app.post("/register")
def register():
    if not rl("reg", 5, 10, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    nick = clean(d.get("nick", ""), 20)
    pw = clean(d.get("password", ""), 100)
    sec = clean(d.get("secret", ""), 100)
    if not NICK_RE.match(nick):
        return bad("Ник: 3-20 символов, латиница/цифры/подчёркивание")
    if not PASS_RE.match(pw):
        return bad("Пароль: минимум 8 символов, буквы и цифры")
    if sec and len(sec) < 10:
        return bad("Секретный код: минимум 10 символов")
    c = get_conn()
    if c.execute("SELECT 1 FROM users WHERE nick=?", (nick,)).fetchone():
        c.close()
        return bad("Такой ник уже занят")
    ph = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    sh = bcrypt.hashpw(sec.encode(), bcrypt.gensalt()).decode() if sec else None
    cur = c.execute("INSERT INTO users(nick,pass_hash,secret_hash) VALUES(?,?,?)", (nick, ph, sh))
    uid = cur.lastrowid
    c.commit(); c.close()
    log_event(uid, "account created", ip=g.ip)
    return jsonify(ok=True, nick=nick)


@app.post("/login")
def login():
    if not rl("login", 10, 1, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    nick = clean(d.get("nick", ""), 20)
    pw = clean(d.get("password", ""), 100)
    c = get_conn()
    u = c.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not u:
        c.close()
        log_event(None, "failed login: unknown nick", "warn", g.ip)
        if bump("fails", g.ip, 15, 10):
            engage_lockdown("перебор паролей с " + g.ip, ban_ip=g.ip)
        return bad("Неверный ник или пароль")
    if u["locked_until"] and u["locked_until"] > now():
        c.close()
        return bad("Аккаунт временно заблокирован, попробуйте позже")
    if not bcrypt.checkpw(pw.encode(), (u["pass_hash"] or "").encode()):
        fa = (u["failed_attempts"] or 0) + 1
        if fa >= 5:
            c.execute("UPDATE users SET failed_attempts=0, locked_until=? WHERE id=?",
                      (plus(minutes=5), u["id"]))
            msg = "Аккаунт заблокирован на 5 минут: слишком много неверных паролей"
        else:
            c.execute("UPDATE users SET failed_attempts=? WHERE id=?", (fa, u["id"]))
            msg = "Неверный ник или пароль"
        c.commit(); c.close()
        log_event(u["id"], "failed login", "warn", g.ip)
        if bump("fails", g.ip, 15, 10):
            engage_lockdown("перебор паролей с " + g.ip, ban_ip=g.ip)
        return bad(msg)
    c.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (u["id"],))
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(user_id,token_hash,expires_at,device) VALUES(?,?,?,?)",
              (u["id"], hashlib.sha256(tok.encode()).hexdigest(), plus(days=7),
               clean(d.get("device", ""), 60) or "web"))
    c.commit(); c.close()
    log_event(u["id"], "login", ip=g.ip)
    return jsonify(ok=True, token=tok, nick=u["nick"], has_recovery=bool(u["secret_hash"]))


@app.post("/recover")
def recover():
    if not rl("recover", 5, 5, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    nick = clean(d.get("nick", ""), 20)
    sec = clean(d.get("secret", ""), 100)
    pw = clean(d.get("new_password", ""), 100)
    if not PASS_RE.match(pw):
        return bad("Пароль: минимум 8 символов, буквы и цифры")
    c = get_conn()
    u = c.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not u or not u["secret_hash"] or not sec or \
            not bcrypt.checkpw(sec.encode(), u["secret_hash"].encode()):
        c.close()
        log_event(u["id"] if u else None, "failed recovery", "warn", g.ip)
        if bump("fails", g.ip, 15, 10):
            engage_lockdown("перебор кодов восстановления с " + g.ip, ban_ip=g.ip)
        return bad("Ник и код не совпадают")
    c.execute("UPDATE users SET pass_hash=?, failed_attempts=0, locked_until=NULL WHERE id=?",
              (bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(), u["id"]))
    c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
    c.commit(); c.close()
    log_event(u["id"], "password reset via recovery code", "warn", g.ip)
    return jsonify(ok=True, msg="Пароль обновлён, войдите заново")


@app.get("/me")
@auth
def me_info():
    u = g.user_row
    return jsonify(ok=True, user={"id": u["id"], "nick": u["nick"],
        "created_at": u["created_at"], "avatar_color": u["avatar_color"],
        "idle_timeout": u["idle_timeout"], "has_secret": bool(u["secret_hash"])})


@app.post("/me/update")
@auth
def me_update():
    d = request.get_json(silent=True) or {}
    color = clean(d.get("avatar_color", ""), 7)
    idle = d.get("idle_timeout", None)
    c = get_conn()
    if color:
        if not COLOR_RE.match(color):
            c.close()
            return bad("Цвет: формат #RRGGBB")
        c.execute("UPDATE users SET avatar_color=? WHERE id=?", (color, g.user))
    if idle is not None:
        if idle not in (0, 15, 30, 60):
            c.close()
            return bad("Авто-выход: 0 (выкл), 15, 30 или 60 минут")
        c.execute("UPDATE users SET idle_timeout=? WHERE id=?", (idle, g.user))
    c.commit(); c.close()
    log_event(g.user, "profile updated", ip=g.ip)
    return jsonify(ok=True)


@app.post("/password/change")
@auth
def password_change():
    if not rl("pwd", 5, 10, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    old = clean(d.get("old", ""), 100)
    new = clean(d.get("new", ""), 100)
    if not bcrypt.checkpw(old.encode(), (g.user_row["pass_hash"] or "").encode()):
        log_event(g.user, "password change failed", "warn", g.ip)
        return bad("Старый пароль неверен")
    if not PASS_RE.match(new):
        return bad("Новый пароль: минимум 8 символов, буквы и цифры")
    c = get_conn()
    c.execute("UPDATE users SET pass_hash=? WHERE id=?",
              (bcrypt.hashpw(new.encode(), bcrypt.gensalt()).decode(), g.user))
    c.commit(); c.close()
    log_event(g.user, "password changed", "warn", g.ip)
    return jsonify(ok=True)


@app.post("/secret/set")
@auth
def secret_set():
    if not rl("secret", 5, 10, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    pw = clean(d.get("password", ""), 100)
    code = clean(d.get("code", ""), 100)
    if len(code) < 10:
        return bad("Секретный код: минимум 10 символов")
    if not bcrypt.checkpw(pw.encode(), (g.user_row["pass_hash"] or "").encode()):
        log_event(g.user, "secret change failed", "warn", g.ip)
        return bad("Пароль неверен")
    c = get_conn()
    c.execute("UPDATE users SET secret_hash=? WHERE id=?",
              (bcrypt.hashpw(code.encode(), bcrypt.gensalt()).decode(), g.user))
    c.commit(); c.close()
    log_event(g.user, "recovery code set", "warn", g.ip)
    return jsonify(ok=True)


# ---------- сессии ----------
@app.get("/sessions")
@auth
def list_sessions():
    c = get_conn()
    rows = c.execute("SELECT id, created_at, expires_at, device FROM sessions WHERE user_id=? ORDER BY id DESC",
                     (g.user,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["current"] = False
        out.append(d)
    cur = c.execute("SELECT id FROM sessions WHERE token_hash=?", (g.token_hash,)).fetchone()
    c.close()
    if cur:
        for d in out:
            if d["id"] == cur[0]:
                d["current"] = True
    return jsonify(ok=True, sessions=out)


@app.post("/sessions/revoke")
@auth
def revoke_session():
    d = request.get_json(silent=True) or {}
    sid = d.get("id", 0)
    c = get_conn()
    c.execute("DELETE FROM sessions WHERE id=? AND user_id=?", (sid, g.user))
    c.commit(); c.close()
    log_event(g.user, "session revoked", "warn", g.ip, "id=" + str(sid))
    return jsonify(ok=True)


@app.post("/sessions/revoke_all")
@auth
def revoke_all():
    c = get_conn()
    c.execute("DELETE FROM sessions WHERE user_id=?", (g.user,))
    c.commit(); c.close()
    log_event(g.user, "signed out everywhere", "warn", g.ip)
    return jsonify(ok=True)

# ---------- друзья ----------
@app.get("/users/search")
@auth
def users_search():
    q = clean(request.args.get("q", ""), 30).replace("%", "\\%").replace("_", "\\_")
    if len(q) < 2:
        return jsonify(ok=True, users=[])
    c = get_conn()
    rows = c.execute(
        "SELECT id, nick, avatar_color FROM users WHERE nick LIKE ? ESCAPE '\\' AND id!=? LIMIT 10",
        ("%" + q + "%", g.user)).fetchall()
    c.close()
    return jsonify(ok=True, users=[dict(r) for r in rows])


@app.post("/friends/request")
@auth
def fr_request():
    if not rl("freq", 10, 5, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    nick = clean(d.get("nick", ""), 20)
    c = get_conn()
    u = c.execute("SELECT id FROM users WHERE nick=?", (nick,)).fetchone()
    if not u:
        c.close()
        return bad("Пользователь не найден")
    if u["id"] == g.user:
        c.close()
        return bad("Заявка самому себе - это уже слишком")
    if c.execute("SELECT 1 FROM friends WHERE user_id=? AND friend_id=?", (u["id"], g.user)).fetchone():
        c.close()
        return bad("Вы уже друзья")
    c.execute("INSERT OR IGNORE INTO friend_requests(from_id,to_id) VALUES(?,?)", (g.user, u["id"]))
    c.commit(); c.close()
    log_event(g.user, "friend request sent", detail="to " + nick)
    return jsonify(ok=True)


@app.post("/friends/respond")
@auth
def fr_respond():
    d = request.get_json(silent=True) or {}
    rid = d.get("request_id", 0)
    accept = bool(d.get("accept"))
    c = get_conn()
    r = c.execute("SELECT * FROM friend_requests WHERE id=? AND to_id=?", (rid, g.user)).fetchone()
    if not r:
        c.close()
        return bad("Заявка не найдена")
    if accept:
        c.execute("INSERT OR IGNORE INTO friends(user_id,friend_id) VALUES(?,?)", (g.user, r["from_id"]))
        c.execute("INSERT OR IGNORE INTO friends(user_id,friend_id) VALUES(?,?)", (r["from_id"], g.user))
        ex = c.execute("""SELECT ch.id FROM chats ch
            JOIN chat_members a ON a.chat_id=ch.id AND a.user_id=?
            JOIN chat_members b ON b.chat_id=ch.id AND b.user_id=?
            WHERE ch.type='private'""", (g.user, r["from_id"])).fetchone()
        if not ex:
            cur = c.execute("INSERT INTO chats(type) VALUES('private')")
            cid = cur.lastrowid
            c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'owner')", (cid, g.user))
            c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'member')", (cid, r["from_id"]))
        c.execute("DELETE FROM friend_requests WHERE id=?", (rid,))
    else:
        c.execute("DELETE FROM friend_requests WHERE id=?", (rid,))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.get("/friends")
@auth
def list_friends():
    c = get_conn()
    rows = c.execute("""SELECT u.id, u.nick, u.avatar_color FROM friends f
        JOIN users u ON u.id=f.friend_id WHERE f.user_id=? ORDER BY u.nick""", (g.user,)).fetchall()
    c.close()
    return jsonify(ok=True, friends=[dict(r) for r in rows])


@app.get("/requests")
@auth
def list_requests():
    c = get_conn()
    rows = c.execute("""SELECT r.id, u.nick, u.avatar_color, r.created_at FROM friend_requests r
        JOIN users u ON u.id=r.from_id WHERE r.to_id=? ORDER BY r.id DESC""", (g.user,)).fetchall()
    c.close()
    return jsonify(ok=True, requests=[dict(r) for r in rows])


@app.delete("/friends/<int:fid>")
@auth
def unfriend(fid):
    c = get_conn()
    c.execute("DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
              (g.user, fid, fid, g.user))
    c.commit(); c.close()
    return jsonify(ok=True)


# ---------- чаты: общие помощники ----------
def member(chat_id, user_id):
    c = get_conn()
    r = c.execute("SELECT role FROM chat_members WHERE chat_id=? AND user_id=?",
                  (chat_id, user_id)).fetchone()
    c.close()
    return r["role"] if r else None


def need_member(chat_id, roles=None):
    role = member(chat_id, g.user)
    if role is None:
        raise ApiError("Нет доступа к этому чату", 403)
    if roles and role not in roles:
        raise ApiError("Недостаточно прав для этого действия", 403)
    return role


def chat_row(chat_id):
    c = get_conn()
    r = c.execute("SELECT * FROM chats WHERE id=?", (chat_id,)).fetchone()
    c.close()
    return r


def purge_expired():
    c = get_conn()
    rows = c.execute("SELECT id FROM chats WHERE expires_at != '' AND expires_at <= ?",
                     (now(),)).fetchall()
    for r in rows:
        atts = c.execute("SELECT attachment_path FROM messages WHERE chat_id=? AND attachment_path!=''",
                         (r["id"],)).fetchall()
        for a in atts:
            p = os.path.join(UPLOAD_DIR, a["attachment_path"])
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        c.execute("DELETE FROM messages WHERE chat_id=?", (r["id"],))
        c.execute("DELETE FROM chat_members WHERE chat_id=?", (r["id"],))
        c.execute("DELETE FROM pinned WHERE chat_id=?", (r["id"],))
        c.execute("DELETE FROM chats WHERE id=?", (r["id"],))
    c.commit(); c.close()


def msg_json(m, c, uid):
    out = {"id": m["id"], "chat_id": m["chat_id"], "sender_id": m["sender_id"],
           "sender": m["sender"], "content": dec(m["content"]),
           "content_type": m["content_type"], "edited": bool(m["edited"]),
           "deleted": bool(m["deleted"]), "created_at": m["created_at"],
           "forwarded_from_id": m["forwarded_from_id"]}
    if m["attachment_path"]:
        out["attachment"] = {"path": m["attachment_path"],
                             "name": dec(m["attachment_name"]), "size": m["attachment_size"]}
    else:
        out["attachment"] = None
    rx = c.execute("""SELECT emoji, COUNT(*) n, MAX(user_id=?) mine FROM reactions
        WHERE message_id=? GROUP BY emoji""", (uid, m["id"])).fetchall()
    out["reactions"] = [{"emoji": r["emoji"], "count": r["n"], "mine": bool(r["mine"])} for r in rx]
    p = c.execute("SELECT question, options FROM polls WHERE message_id=?", (m["id"],)).fetchone()
    if p:
        opts = json.loads(p["options"])
        votes = {r["option_idx"]: r["n"] for r in c.execute(
            "SELECT option_idx, COUNT(*) n FROM poll_votes WHERE message_id=? GROUP BY option_idx",
            (m["id"],))}
        mine = c.execute("SELECT option_idx FROM poll_votes WHERE message_id=? AND user_id=?",
                         (m["id"], uid)).fetchone()
        out["poll"] = {"question": dec(p["question"]), "options": opts,
                       "votes": [votes.get(i, 0) for i in range(len(opts))],
                       "total": sum(votes.values()),
                       "mine": (mine["option_idx"] if mine else None)}
    ch = c.execute("SELECT title FROM checklists WHERE message_id=?", (m["id"],)).fetchone()
    if ch:
        items = [{"idx": r["idx"], "text": dec(r["text"]), "done": bool(r["done"])}
                 for r in c.execute("SELECT idx, text, done FROM checklist_items WHERE message_id=? ORDER BY idx",
                                    (m["id"],))]
        out["checklist"] = {"title": dec(ch["title"]), "items": items}
    pin = c.execute("SELECT 1 FROM pinned WHERE chat_id=? AND message_id=?",
                    (m["chat_id"], m["id"])).fetchone()
    out["pinned"] = bool(pin)
    return out


# ---------- чаты: список и создание ----------
@app.get("/chats")
@auth
def list_chats():
    purge_expired()
    c = get_conn()
    rows = c.execute("""SELECT ch.* FROM chats ch
        JOIN chat_members cm ON cm.chat_id=ch.id AND cm.user_id=? ORDER BY ch.id DESC""",
                     (g.user,)).fetchall()
    out = []
    for ch in rows:
        d = dict(ch)
        d["peer"] = None
        if ch["type"] == "private":
            p = c.execute("""SELECT u.id, u.nick, u.avatar_color FROM chat_members cm2
                JOIN users u ON u.id=cm2.user_id WHERE cm2.chat_id=? AND cm2.user_id!=?""",
                          (ch["id"], g.user)).fetchone()
            d["peer"] = dict(p) if p else None
        unread = c.execute("""SELECT COUNT(*) FROM messages m
            LEFT JOIN chat_members cm3 ON cm3.chat_id=m.chat_id AND cm3.user_id=?
            WHERE m.chat_id=? AND m.sender_id!=? AND m.deleted=0
              AND m.created_at > COALESCE(cm3.last_read,'')""",
                           (g.user, ch["id"], g.user)).fetchone()[0]
        d["unread"] = unread
        if ch["type"] == "group":
            d["members"] = [dict(r) for r in c.execute(
                """SELECT u.id, u.nick, u.avatar_color, cm.role FROM chat_members cm
                JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? ORDER BY u.nick""", (ch["id"],))]
        else:
            d["members"] = []
        last = c.execute("""SELECT m.content, m.content_type, m.created_at, m.sender_id, m.deleted,
            u.nick sender FROM messages m JOIN users u ON u.id=m.sender_id
            WHERE m.chat_id=? ORDER BY m.id DESC LIMIT 1""", (ch["id"],)).fetchone()
        d["last"] = dict(last) if last else None
        out.append(d)
    c.close()
    return jsonify(ok=True, chats=out)


@app.post("/chats")
@auth
def create_chat():
    d = request.get_json(silent=True) or {}
    try:
        fid = int(d.get("friend_id", 0) or 0)
    except (TypeError, ValueError):
        return bad("Некорректный друг")
    if fid == g.user:
        return bad("Нельзя создать чат с самим собой")
    c = get_conn()
    if not c.execute("SELECT 1 FROM friends WHERE user_id=? AND friend_id=?", (g.user, fid)).fetchone():
        c.close()
        return bad("Чаты создаются только с друзьями")
    ex = c.execute("""SELECT ch.id FROM chats ch
        JOIN chat_members a ON a.chat_id=ch.id AND a.user_id=?
        JOIN chat_members b ON b.chat_id=ch.id AND b.user_id=?
        WHERE ch.type='private'""", (g.user, fid)).fetchone()
    if ex:
        cid = ex[0]
    else:
        cur = c.execute("INSERT INTO chats(type) VALUES('private')")
        cid = cur.lastrowid
        c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'owner')", (cid, g.user))
        c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'member')", (cid, fid))
    c.commit(); c.close()
    return jsonify(ok=True, chat_id=cid)


TTL_MAP = {"1h": lambda: plus(hours=1), "24h": lambda: plus(hours=24),
           "7d": lambda: plus(days=7), "none": lambda: ""}


@app.post("/chats/temp")
@auth
def create_temp_chat():
    d = request.get_json(silent=True) or {}
    try:
        fid = int(d.get("friend_id", 0) or 0)
    except (TypeError, ValueError):
        return bad("Некорректный друг")
    ttl = d.get("ttl", "24h")
    if ttl not in TTL_MAP:
        return bad("Неизвестный срок жизни")
    if fid == g.user:
        return bad("Нельзя создать чат с самим собой")
    c = get_conn()
    if not c.execute("SELECT 1 FROM friends WHERE user_id=? AND friend_id=?", (g.user, fid)).fetchone():
        c.close()
        return bad("Чаты создаются только с друзьями")
    cur = c.execute("INSERT INTO chats(type,expires_at) VALUES('private',?)", (TTL_MAP[ttl](),))
    cid = cur.lastrowid
    c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'owner')", (cid, g.user))
    c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'member')", (cid, fid))
    c.commit(); c.close()
    log_event(g.user, "temp chat created", ip=g.ip, detail="ttl=" + ttl)
    return jsonify(ok=True, chat_id=cid)


@app.get("/chats/<int:cid>")
@auth
def chat_detail(cid):
    need_member(cid)
    ch = chat_row(cid)
    if not ch:
        return bad("Чат не найден")
    c = get_conn()
    d = dict(ch)
    if ch["type"] == "private":
        p = c.execute("""SELECT u.id, u.nick, u.avatar_color FROM chat_members cm
            JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? AND cm.user_id!=?""",
                      (cid, g.user)).fetchone()
        d["peer"] = dict(p) if p else None
        d["members"] = []
    else:
        d["peer"] = None
        d["members"] = [dict(r) for r in c.execute(
            """SELECT u.id, u.nick, u.avatar_color, cm.role FROM chat_members cm
            JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? ORDER BY u.nick""", (cid,))]
    pinned = c.execute("""SELECT m.*, u.nick sender FROM pinned pn
        JOIN messages m ON m.id=pn.message_id JOIN users u ON u.id=m.sender_id
        WHERE pn.chat_id=? ORDER BY pn.message_id""", (cid,)).fetchall()
    d["pinned"] = [msg_json(m, c, g.user) for m in pinned]
    d["my_role"] = member(cid, g.user)
    c.close()
    return jsonify(ok=True, chat=d)


@app.delete("/chats/<int:cid>")
@auth
def delete_chat(cid):
    role = need_member(cid)
    ch = chat_row(cid)
    if ch["type"] == "group" and role != "owner":
        return bad("Удалить группу может только владелец")
    c = get_conn()
    for a in c.execute("SELECT attachment_path FROM messages WHERE chat_id=? AND attachment_path!=''",
                       (cid,)).fetchall():
        p = os.path.join(UPLOAD_DIR, a["attachment_path"])
        if os.path.isfile(p):
            try:
                os.remove(p)
            except OSError:
                pass
    c.execute("DELETE FROM messages WHERE chat_id=?", (cid,))
    c.execute("DELETE FROM chat_members WHERE chat_id=?", (cid,))
    c.execute("DELETE FROM pinned WHERE chat_id=?", (cid,))
    c.execute("DELETE FROM chats WHERE id=?", (cid,))
    c.commit(); c.close()
    log_event(g.user, "chat deleted", "warn", g.ip, "chat=" + str(cid))
    return jsonify(ok=True)


@app.post("/chats/<int:cid>/read")
@auth
def mark_read(cid):
    need_member(cid)
    c = get_conn()
    c.execute("UPDATE chat_members SET last_read=? WHERE chat_id=? AND user_id=?",
              (now(), cid, g.user))
    c.commit(); c.close()
    return jsonify(ok=True)

# ---------- группы ----------
@app.post("/groups")
@auth
def create_group():
    d = request.get_json(silent=True) or {}
    name = clean(d.get("name", ""), 60)
    ttl = d.get("ttl", "none")
    members = d.get("member_ids") or []
    if not name:
        return bad("Название группы обязательно")
    if not isinstance(members, list) or len(members) > 49:
        return bad("До 50 участников")
    if ttl not in TTL_MAP:
        return bad("Неизвестный срок жизни")
    c = get_conn()
    cur = c.execute("INSERT INTO chats(type,name,owner_id,expires_at) VALUES('group',?,?,?)",
                    (name, g.user, TTL_MAP[ttl]()))
    cid = cur.lastrowid
    c.execute("INSERT INTO chat_members(chat_id,user_id,role) VALUES(?,?,'owner')", (cid, g.user))
    for m in members:
        try:
            uid = int(m)
        except (TypeError, ValueError):
            continue
        if uid == g.user:
            continue
        if c.execute("SELECT 1 FROM friends WHERE user_id=? AND friend_id=?", (g.user, uid)).fetchone():
            c.execute("INSERT OR IGNORE INTO chat_members(chat_id,user_id,role) VALUES(?,?,'member')",
                      (cid, uid))
    c.commit(); c.close()
    log_event(g.user, "group created", ip=g.ip, detail=name)
    return jsonify(ok=True, chat_id=cid)


@app.get("/groups")
@auth
def list_groups():
    c = get_conn()
    rows = c.execute("""SELECT ch.* FROM chats ch
        JOIN chat_members cm ON cm.chat_id=ch.id AND cm.user_id=?
        WHERE ch.type='group' ORDER BY ch.id DESC""", (g.user,)).fetchall()
    out = []
    for ch in rows:
        d = dict(ch)
        d["unread"] = c.execute("""SELECT COUNT(*) FROM messages m
            LEFT JOIN chat_members cm3 ON cm3.chat_id=m.chat_id AND cm3.user_id=?
            WHERE m.chat_id=? AND m.sender_id!=? AND m.deleted=0
              AND m.created_at > COALESCE(cm3.last_read,'')""",
                                (g.user, ch["id"], g.user)).fetchone()[0]
        d["members"] = [dict(r) for r in c.execute(
            """SELECT u.id, u.nick, u.avatar_color, cm.role FROM chat_members cm
            JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? ORDER BY u.nick""", (ch["id"],))]
        last = c.execute("""SELECT m.content, m.content_type, m.created_at, m.deleted, u.nick sender
            FROM messages m JOIN users u ON u.id=m.sender_id
            WHERE m.chat_id=? ORDER BY m.id DESC LIMIT 1""", (ch["id"],)).fetchone()
        d["last"] = dict(last) if last else None
        out.append(d)
    c.close()
    return jsonify(ok=True, groups=out)


@app.post("/groups/<int:cid>/invite")
@auth
def group_invite(cid):
    need_member(cid, ("owner", "admin"))
    d = request.get_json(silent=True) or {}
    try:
        uid = int(d.get("user_id", 0) or 0)
    except (TypeError, ValueError):
        return bad("Некорректный пользователь")
    c = get_conn()
    cnt = c.execute("SELECT COUNT(*) FROM chat_members WHERE chat_id=?", (cid,)).fetchone()[0]
    if cnt >= 50:
        c.close()
        return bad("Лимит группы: 50 участников")
    if c.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
        c.execute("INSERT OR IGNORE INTO chat_members(chat_id,user_id,role) VALUES(?,?,'member')",
                  (cid, uid))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.post("/groups/<int:cid>/kick")
@auth
def group_kick(cid):
    role = need_member(cid, ("owner", "admin"))
    d = request.get_json(silent=True) or {}
    try:
        uid = int(d.get("user_id", 0) or 0)
    except (TypeError, ValueError):
        return bad("Некорректный пользователь")
    c = get_conn()
    t = c.execute("SELECT role FROM chat_members WHERE chat_id=? AND user_id=?", (cid, uid)).fetchone()
    if not t:
        c.close()
        return bad("Участник не найден")
    if t["role"] == "owner":
        c.close()
        return bad("Владельца нельзя исключить")
    if role == "admin" and t["role"] == "admin":
        c.close()
        return bad("Админ не может исключить админа")
    c.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (cid, uid))
    c.commit(); c.close()
    log_event(g.user, "member kicked", "warn", g.ip, "chat=" + str(cid))
    return jsonify(ok=True)


@app.post("/groups/<int:cid>/role")
@auth
def group_role(cid):
    need_member(cid, ("owner",))
    d = request.get_json(silent=True) or {}
    try:
        uid = int(d.get("user_id", 0) or 0)
    except (TypeError, ValueError):
        return bad("Некорректный пользователь")
    role = clean(d.get("role", ""), 10)
    if role not in ("admin", "member"):
        return bad("Роль: admin или member")
    c = get_conn()
    t = c.execute("SELECT role FROM chat_members WHERE chat_id=? AND user_id=?", (cid, uid)).fetchone()
    if not t or t["role"] == "owner":
        c.close()
        return bad("Нельзя менять роль владельца")
    c.execute("UPDATE chat_members SET role=? WHERE chat_id=? AND user_id=?", (role, cid, uid))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.delete("/groups/<int:cid>/leave")
@auth
def group_leave(cid):
    role = need_member(cid)
    c = get_conn()
    if role == "owner":
        for a in c.execute("SELECT attachment_path FROM messages WHERE chat_id=? AND attachment_path!=''",
                           (cid,)).fetchall():
            p = os.path.join(UPLOAD_DIR, a["attachment_path"])
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        c.execute("DELETE FROM messages WHERE chat_id=?", (cid,))
        c.execute("DELETE FROM chat_members WHERE chat_id=?", (cid,))
        c.execute("DELETE FROM pinned WHERE chat_id=?", (cid,))
        c.execute("DELETE FROM chats WHERE id=?", (cid,))
    else:
        c.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (cid, g.user))
    c.commit(); c.close()
    return jsonify(ok=True)


# ---------- сообщения ----------
@app.get("/chats/<int:cid>/messages")
@app.get("/groups/<int:cid>/messages")
@auth
def list_messages(cid):
    need_member(cid)
    after = request.args.get("after", 0, type=int)
    c = get_conn()
    rows = c.execute("""SELECT m.*, u.nick sender FROM messages m
        JOIN users u ON u.id=m.sender_id WHERE m.chat_id=? AND m.id>? ORDER BY m.id""",
                     (cid, after)).fetchall()
    out = [msg_json(m, c, g.user) for m in rows]
    c.execute("UPDATE chat_members SET last_read=? WHERE chat_id=? AND user_id=?",
              (now(), cid, g.user))
    c.commit(); c.close()
    return jsonify(ok=True, messages=out)


@app.post("/chats/<int:cid>/messages")
@app.post("/groups/<int:cid>/messages")
@auth
def send_message(cid):
    need_member(cid)
    if not rl("msg", 40, 1, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    ct = d.get("content_type", "text")
    if ct not in CT_OK:
        return bad("Неизвестный тип сообщения")
    content = clean(d.get("content", ""), 4000)
    if ct == "text" and not content:
        return bad("Пустое сообщение")
    att = d.get("attachment") or None
    if att:
        if not isinstance(att, dict) or not NAME_RE.match(str(att.get("path", ""))):
            return bad("Некорректное вложение")
        if att.get("size", 0) and int(att.get("size", 0)) > 5 * 1024 * 1024:
            return bad("Вложение больше 5 МБ")
    q = opts = ttl_hdr = items = None
    if ct == "poll":
        q = clean(d.get("question", ""), 200)
        opts = [clean(o, 120) for o in (d.get("options") or [])]
        if not q or len(opts) < 2 or len(opts) > 6 or any(not o for o in opts):
            return bad("Опрос: вопрос и 2-6 непустых вариантов")
    if ct == "checklist":
        ttl_hdr = clean(d.get("title", ""), 200)
        items = [clean(i, 200) for i in (d.get("items") or [])]
        if not ttl_hdr or not items or len(items) > 20 or any(not i for i in items):
            return bad("Чек-лист: заголовок и до 20 непустых пунктов")
    c = get_conn()
    cur = c.execute("""INSERT INTO messages(chat_id, sender_id, content, content_type,
        attachment_path, attachment_name, attachment_size) VALUES(?,?,?,?,?,?,?)""",
                    (cid, g.user, enc(content), ct,
                     (att or {}).get("path", ""), enc((att or {}).get("name", "")),
                     int((att or {}).get("size", 0) or 0)))
    mid = cur.lastrowid
    if ct == "poll":
        c.execute("INSERT INTO polls(message_id, question, options) VALUES(?,?,?)",
                  (mid, enc(q), json.dumps(opts, ensure_ascii=False)))
    if ct == "checklist":
        c.execute("INSERT INTO checklists(message_id, title) VALUES(?,?)", (mid, enc(ttl_hdr)))
        for i, t in enumerate(items):
            c.execute("INSERT INTO checklist_items(message_id, idx, text) VALUES(?,?,?)",
                      (mid, i, enc(t)))
    c.execute("UPDATE chat_members SET last_read=? WHERE chat_id=? AND user_id=?",
              (now(), cid, g.user))
    row = c.execute("""SELECT m.*, u.nick sender FROM messages m
        JOIN users u ON u.id=m.sender_id WHERE m.id=?""", (mid,)).fetchone()
    out = msg_json(row, c, g.user)
    c.commit(); c.close()
    return jsonify(ok=True, message=out)


@app.get("/messages/<int:mid>")
@auth
def get_one_message(mid):
    c = get_conn()
    m = c.execute("""SELECT m.*, u.nick sender FROM messages m
        JOIN users u ON u.id=m.sender_id WHERE m.id=?""", (mid,)).fetchone()
    if not m:
        c.close()
        return bad("Сообщение не найдено")
    if member(m["chat_id"], g.user) is None:
        c.close()
        raise ApiError("Нет доступа к этому сообщению", 403)
    out = msg_json(m, c, g.user)
    c.close()
    return jsonify(ok=True, message=out)


@app.post("/messages/edit/<int:mid>")
@auth
def edit_message(mid):
    if not rl("edit", 20, 1, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    content = clean(d.get("content", ""), 4000)
    c = get_conn()
    m = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or m["deleted"] or m["content_type"] == "system":
        c.close()
        return bad("Сообщение не найдено")
    if m["sender_id"] != g.user:
        c.close()
        raise ApiError("Редактировать можно только свои сообщения", 403)
    if m["content_type"] not in ("text",):
        c.close()
        return bad("Этот тип сообщения не редактируется")
    c.execute("UPDATE messages SET content=?, edited=1 WHERE id=?", (enc(content), mid))
    row = c.execute("""SELECT m.*, u.nick sender FROM messages m
        JOIN users u ON u.id=m.sender_id WHERE m.id=?""", (mid,)).fetchone()
    out = msg_json(row, c, g.user)
    c.commit(); c.close()
    return jsonify(ok=True, message=out)


@app.post("/messages/delete/<int:mid>")
@auth
def delete_message(mid):
    d = request.get_json(silent=True) or {}
    for_all = bool(d.get("for_all"))
    c = get_conn()
    m = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m:
        c.close()
        return bad("Сообщение не найдено")
    role = member(m["chat_id"], g.user)
    if role is None:
        c.close()
        raise ApiError("Нет доступа", 403)
    ch = c.execute("SELECT type, owner_id FROM chats WHERE id=?", (m["chat_id"],)).fetchone()
    can_all = m["sender_id"] == g.user or \
        (ch["type"] == "group" and role in ("owner", "admin"))
    if for_all and not can_all:
        c.close()
        raise ApiError("Удалять для всех может автор, админ или владелец", 403)
    if for_all:
        c.execute("UPDATE messages SET deleted=1, content='', attachment_path='', attachment_name='' WHERE id=?", (mid,))
        c.execute("DELETE FROM reactions WHERE message_id=?", (mid,))
        c.execute("DELETE FROM polls WHERE message_id=?", (mid,))
        c.execute("DELETE FROM poll_votes WHERE message_id=?", (mid,))
        c.execute("DELETE FROM checklists WHERE message_id=?", (mid,))
        c.execute("DELETE FROM checklist_items WHERE message_id=?", (mid,))
        c.execute("DELETE FROM pinned WHERE message_id=?", (mid,))
        if m["attachment_path"]:
            p = os.path.join(UPLOAD_DIR, m["attachment_path"])
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
    else:
        c.execute("UPDATE messages SET deleted=1 WHERE id=?", (mid,))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.post("/messages/forward")
@auth
def forward():
    if not rl("fwd", 20, 1, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    mid = d.get("message_id", 0)
    targets = d.get("targets") or []
    if not isinstance(targets, list) or not targets or len(targets) > 10:
        return bad("Выберите от 1 до 10 чатов для пересылки")
    c = get_conn()
    src = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not src or src["deleted"] or src["content_type"] == "system":
        c.close()
        return bad("Это сообщение пересылать нельзя")
    if member(src["chat_id"], g.user) is None:
        c.close()
        raise ApiError("Нет доступа к исходному сообщению", 403)
    out = []
    for t in targets:
        try:
            tcid = int(t)
        except (TypeError, ValueError):
            continue
        if member(tcid, g.user) is None:
            continue
        cur = c.execute("""INSERT INTO messages(chat_id, sender_id, content, content_type,
            forwarded_from_id, attachment_path, attachment_name, attachment_size)
            VALUES(?,?,?,?,?,?,?,?)""",
                        (tcid, g.user, src["content"], src["content_type"], src["id"],
                         src["attachment_path"], src["attachment_name"], src["attachment_size"]))
        new_id = cur.lastrowid
        p = c.execute("SELECT question, options FROM polls WHERE message_id=?", (mid,)).fetchone()
        if p:
            c.execute("INSERT INTO polls(message_id, question, options) VALUES(?,?,?)",
                      (new_id, p["question"], p["options"]))
        chl = c.execute("SELECT title FROM checklists WHERE message_id=?", (mid,)).fetchone()
        if chl:
            c.execute("INSERT INTO checklists(message_id, title) VALUES(?,?)", (new_id, chl["title"]))
            for it in c.execute("SELECT idx, text FROM checklist_items WHERE message_id=?",
                                (mid,)).fetchall():
                c.execute("INSERT INTO checklist_items(message_id, idx, text) VALUES(?,?,?)",
                          (new_id, it["idx"], it["text"]))
        row = c.execute("""SELECT m.*, u.nick sender FROM messages m
            JOIN users u ON u.id=m.sender_id WHERE m.id=?""", (new_id,)).fetchone()
        out.append(msg_json(row, c, g.user))
    c.commit(); c.close()
    return jsonify(ok=True, messages=out)


@app.post("/messages/react/<int:mid>")
@auth
def react(mid):
    if not rl("react", 30, 1, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    emoji = clean(d.get("emoji", ""), 8)
    if emoji not in EMOJI_OK:
        return bad("Такая реакция не входит в белый список")
    c = get_conn()
    m = c.execute("SELECT chat_id, deleted FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or m["deleted"]:
        c.close()
        return bad("Сообщение не найдено")
    if member(m["chat_id"], g.user) is None:
        c.close()
        raise ApiError("Нет доступа", 403)
    ex = c.execute("SELECT id FROM reactions WHERE message_id=? AND user_id=?", (mid, g.user)).fetchone()
    if ex:
        c.execute("DELETE FROM reactions WHERE id=?", (ex[0],))
    else:
        c.execute("INSERT INTO reactions(message_id,user_id,emoji) VALUES(?,?,?)", (mid, g.user, emoji))
    c.commit(); c.close()
    return jsonify(ok=True, toggled=not bool(ex))


# ---------- опросы и чек-листы ----------
@app.post("/poll/<int:mid>/vote")
@auth
def poll_vote(mid):
    d = request.get_json(silent=True) or {}
    try:
        idx = int(d.get("option_idx", -1))
    except (TypeError, ValueError):
        return bad("Некорректный вариант")
    c = get_conn()
    m = c.execute("SELECT chat_id FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or member(m["chat_id"], g.user) is None:
        c.close()
        raise ApiError("Нет доступа", 403)
    p = c.execute("SELECT options FROM polls WHERE message_id=?", (mid,)).fetchone()
    if not p:
        c.close()
        return bad("Это не опрос")
    if idx < 0 or idx >= len(json.loads(p["options"])):
        c.close()
        return bad("Нет такого варианта")
    c.execute("""INSERT INTO poll_votes(message_id, user_id, option_idx) VALUES(?,?,?)
        ON CONFLICT(message_id, user_id) DO UPDATE SET option_idx=excluded.option_idx""",
              (mid, g.user, idx))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.post("/checklist/<int:mid>/toggle")
@auth
def checklist_toggle(mid):
    d = request.get_json(silent=True) or {}
    try:
        idx = int(d.get("idx", -1))
    except (TypeError, ValueError):
        return bad("Некорректный пункт")
    c = get_conn()
    m = c.execute("SELECT chat_id FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or member(m["chat_id"], g.user) is None:
        c.close()
        raise ApiError("Нет доступа", 403)
    it = c.execute("SELECT done FROM checklist_items WHERE message_id=? AND idx=?", (mid, idx)).fetchone()
    if not it:
        c.close()
        return bad("Нет такого пункта")
    c.execute("UPDATE checklist_items SET done=? WHERE message_id=? AND idx=?",
              (0 if it["done"] else 1, mid, idx))
    c.commit(); c.close()
    return jsonify(ok=True)


# ---------- закрепление ----------
@app.post("/chats/<int:cid>/pin/<int:mid>")
@app.post("/groups/<int:cid>/pin/<int:mid>")
@auth
def pin_msg(cid, mid):
    role = need_member(cid)
    ch = chat_row(cid)
    if ch["type"] == "group" and role not in ("owner", "admin"):
        raise ApiError("Закреплять могут админы и владелец", 403)
    c = get_conn()
    m = c.execute("SELECT id FROM messages WHERE id=? AND chat_id=? AND deleted=0 AND content_type!='system'",
                  (mid, cid)).fetchone()
    if not m:
        c.close()
        return bad("Сообщение не найдено")
    c.execute("INSERT OR IGNORE INTO pinned(chat_id, message_id) VALUES(?,?)", (cid, mid))
    c.commit(); c.close()
    return jsonify(ok=True)


@app.delete("/chats/<int:cid>/pin/<int:mid>")
@app.delete("/groups/<int:cid>/pin/<int:mid>")
@auth
def unpin_msg(cid, mid):
    need_member(cid)
    c = get_conn()
    c.execute("DELETE FROM pinned WHERE chat_id=? AND message_id=?", (cid, mid))
    c.commit(); c.close()
    return jsonify(ok=True)


# ---------- скрепка ----------
ALLOWED_MIME = {"image/png": ".png", "image/jpeg": ".jpg",
                "image/gif": ".gif", "image/webp": ".webp"}
MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF8", b"RIFF")


@app.post("/upload")
@auth
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return bad("Файл не выбран")
    if f.content_type not in ALLOWED_MIME:
        return bad("Только PNG/JPG/GIF/WebP")
    data = f.read()
    if len(data) > 5 * 1024 * 1024:
        return bad("Максимум 5 МБ")
    if not any(data.startswith(s) for s in MAGIC):
        return bad("Файл не похож на изображение (магическая подпись не совпала)")
    name = secrets.token_hex(16) + ALLOWED_MIME[f.content_type]
    with open(os.path.join(UPLOAD_DIR, name), "wb") as fp:
        fp.write(data)
    c = get_conn()
    c.execute("INSERT INTO attachments(filename,mime,size) VALUES(?,?,?)",
              (name, f.content_type, len(data)))
    c.commit(); c.close()
    log_event(g.user, "attachment uploaded", ip=g.ip, detail=name)
    return jsonify(ok=True, path=name, name=clean(f.filename, 120), size=len(data))


@app.get("/uploads/<name>")
@auth
def get_upload(name):
    if not NAME_RE.match(name):
        abort(404)
    resp = send_from_directory(UPLOAD_DIR, name, max_age=3600)
    resp.headers["Cache-Control"] = "private, max-age=3600"
    return resp


# ---------- поиск, пинг, безопасность ----------
@app.get("/search")
@auth
def search():
    q = clean(request.args.get("q", ""), 60)
    if len(q) < 2:
        return jsonify(ok=True, results=[])
    ql = q.lower()
    c = get_conn()
    chats = c.execute("""SELECT ch.id, ch.type, ch.name FROM chats ch
        JOIN chat_members cm ON cm.chat_id=ch.id AND cm.user_id=?""", (g.user,)).fetchall()
    results = []
    for ch in chats:
        title = ch["name"]
        if ch["type"] == "private":
            p = c.execute("""SELECT u.nick FROM chat_members cm
                JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? AND cm.user_id!=?""",
                          (ch["id"], g.user)).fetchone()
            title = p["nick"] if p else "чат"
        if ql in title.lower():
            results.append({"kind": "chat", "chat_id": ch["id"], "title": title})
    msgs = c.execute("""SELECT m.id, m.chat_id, m.content, m.created_at FROM messages m
        JOIN chat_members cm ON cm.chat_id=m.chat_id AND cm.user_id=?
        WHERE m.deleted=0 AND m.content_type='text' ORDER BY m.id DESC LIMIT 800""",
                     (g.user,)).fetchall()
    for m in msgs:
        t = dec(m["content"])
        if ql in t.lower():
            results.append({"kind": "message", "chat_id": m["chat_id"], "message_id": m["id"],
                            "snippet": t[:80], "created_at": m["created_at"]})
            if len(results) >= 30:
                break
    c.close()
    return jsonify(ok=True, results=results[:30])


@app.get("/ping")
def ping():
    raw = request.headers.get("Authorization", "")
    tok = raw[7:] if raw.startswith("Bearer ") else raw
    if tok:
        th = hashlib.sha256(tok.encode()).hexdigest()
        c = get_conn()
        s = c.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
        if s:
            u = c.execute("SELECT idle_timeout FROM users WHERE id=?", (s["user_id"],)).fetchone()
            it = (u["idle_timeout"] if u else 0) or 0
            c.execute("UPDATE sessions SET expires_at=? WHERE id=?", (plus(days=7), s["id"]))
            if it:
                c.execute("UPDATE sessions SET idle_deadline=? WHERE id=?",
                          (plus(minutes=it), s["id"]))
            c.commit()
        c.close()
    return jsonify(ok=True, t=now(), lockdown=LOCKDOWN["active"])


@app.get("/security/summary")
@auth
def sec_summary():
    c = get_conn()
    sess = [dict(r) for r in c.execute(
        "SELECT id, created_at, expires_at, device FROM sessions WHERE user_id=? ORDER BY id DESC",
        (g.user,))]
    cur = c.execute("SELECT id FROM sessions WHERE token_hash=?", (g.token_hash,)).fetchone()
    for s in sess:
        s["current"] = bool(cur) and s["id"] == cur[0]
    logs = [dict(r) for r in c.execute(
        """SELECT event, severity, ip, detail, created_at FROM security_log
        WHERE user_id=? OR user_id IS NULL ORDER BY id DESC LIMIT 50""", (g.user,))]
    threats = c.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    c.close()
    return jsonify(ok=True, sessions=sess, log=logs, threats_total=threats, lockdown=LOCKDOWN)


# ---------- пульт аварийного режима ----------
@app.get("/lockdown/status")
def lockdown_status():
    return jsonify(ok=True, lockdown=LOCKDOWN)


@app.post("/lockdown/engage")
@auth
def lockdown_engage():
    if not rl("engage", 3, 10, g.ip):
        return rl_err()
    engage_lockdown("аварийный режим запущен пользователем " + g.nick)
    return jsonify(ok=True, lockdown=LOCKDOWN)


@app.post("/lockdown/unlock")
def lockdown_unlock():
    if not rl("unlock", 5, 5, g.ip):
        return rl_err()
    d = request.get_json(silent=True) or {}
    nick = clean(d.get("nick", ""), 20)
    pw = clean(d.get("password", ""), 100)
    sec = clean(d.get("secret", ""), 100)
    c = get_conn()
    u = c.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not u or not bcrypt.checkpw(pw.encode(), (u["pass_hash"] or "").encode()):
        c.close()
        log_event(None, "unlock attempt failed", "warn", g.ip)
        return bad("Не совпало. Изоляция продолжается")
    if u["secret_hash"]:
        if not sec or not bcrypt.checkpw(sec.encode(), u["secret_hash"].encode()):
            c.close()
            log_event(u["id"], "unlock attempt failed (code)", "warn", g.ip)
            return bad("Не совпало. Изоляция продолжается")
    lift_lockdown()
    tok = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(user_id,token_hash,expires_at,device) VALUES(?,?,?,?)",
              (u["id"], hashlib.sha256(tok.encode()).hexdigest(), plus(days=7), "unlock"))
    c.commit(); c.close()
    log_event(u["id"], "isolation unlocked", "warn", g.ip)
    return jsonify(ok=True, token=tok, nick=u["nick"])


if __name__ == "__main__":
    init_db()
    load_lockdown()
    print("=" * 50)
    print(" PRISM :: SECURITY CORE ONLINE")
    print(" шифрование хранилища: Fernet (AES-CBC + HMAC)")
    print(" режим изоляции:", "ACTIVE" if LOCKDOWN["active"] else "standby")
    print("=" * 50)
    app.run(host="127.0.0.1", port=5000, debug=False)
