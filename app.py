# -*- coding: utf-8 -*-
"""Prism backend: защищённый сервер мессенджера."""
import os, json, base64, threading, time, hashlib, sqlite3
from datetime import timedelta
from flask import Flask, request, jsonify, g
from flask_cors import CORS
import bcrypt
from cryptography.fernet import Fernet
from database import get_conn, migrate

KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret.key")
if not os.path.exists(KEY_PATH):
    open(KEY_PATH, "wb").write(Fernet.generate_key())
f = Fernet(open(KEY_PATH, "rb").read())

ALLOWED_ORIGINS = ["http://127.0.0.1:5500", "http://localhost:5500"]
EMOJI_WHITELIST = ["👍", "❤️", "🔥", "😂", "😮", "😢"]
GROUP_LIMIT = 50
LOCK_SECONDS = 300
MAX_ATTEMPTS = 5
SESSION_DAYS = 7

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": ALLOWED_ORIGINS}}, supports_credentials=True)

# ---------- заголовки безопасности ----------
@app.after_request
def sec_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp

# ---------- rate limit ----------
_rl_lock = threading.Lock()
_rl = {}
def limited(bucket, limit, window):
    def wrap(fn):
        def inner(*a, **kw):
            ip = request.headers.get("X-Forwarded-For", request.remote_addr or "?")
            key = (bucket, ip)
            now = time.time()
            with _rl_lock:
                hits = [t for t in _rl.get(key, []) if now - t < window]
                if len(hits) >= limit:
                    return jsonify(ok=False, error="Слишком много запросов. Подожди немного."), 429
                hits.append(now)
                _rl[key] = hits
            return fn(*a, **kw)
        inner.__name__ = fn.__name__
        return inner
    return wrap

# ---------- авторизация ----------
def auth():
    h = request.headers.get("Authorization", "")
    if not h.startswith("Bearer "):
        return None
    th = hashlib.sha256(h[7:].encode()).hexdigest()
    conn = get_conn()
    s = conn.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
    if not s or s["expires_at"] and s["expires_at"] < time.time():
        conn.close(); return None
    conn.execute("UPDATE sessions SET last_seen=datetime('now','localtime') WHERE id=?", (s["id"],))
    conn.commit()
    u = conn.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
    conn.close()
    return u

def need_auth():
    u = auth()
    if not u:
        return None, (jsonify(ok=False, error="Требуется вход"), 401)
    return u, None

def slog(uid, event):
    conn = get_conn()
    conn.execute("INSERT INTO security_log(user_id,event,ip) VALUES(?,?,?)",
                 (uid, event, request.headers.get("X-Forwarded-For", request.remote_addr or "?")))
    conn.commit(); conn.close()

def enc(s): return f.encrypt(s.encode()).decode()
def dec(s):
    try: return f.decrypt(s.encode()).decode()
    except Exception: return "🔒"

def urow(u):
    if not u: return None
    return {"id": u["id"], "nick": u["nick"], "group_add_mode": u["group_add_mode"],
            "has_recovery": bool(u["recovery_code_hash"]), "created_at": u["created_at"]}

def token_auth():
    u = auth()
    if not u: return None
    return u

# ---------- AUTH ----------
@app.route("/register", methods=["POST"])
@limited("register", 5, 300)
def register():
    d = request.get_json(force=True, silent=True) or {}
    nick = (d.get("nick") or "").strip()
    pw = d.get("password") or ""
    if not (3 <= len(nick) <= 20):
        return jsonify(ok=False, error="Ник: от 3 до 20 символов"), 400
    if len(pw) < 8 or not any(c.isdigit() for c in pw) or not any(c.isalpha() for c in pw):
        return jsonify(ok=False, error="Пароль: минимум 8 символов, буквы и цифры"), 400
    conn = get_conn()
    if conn.execute("SELECT id FROM users WHERE nick=?", (nick,)).fetchone():
        conn.close(); return jsonify(ok=False, error="Ник занят"), 400
    h = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    cur = conn.execute("INSERT INTO users(nick,password_hash) VALUES(?,?)", (nick, h))
    uid = cur.lastrowid
    conn.commit(); conn.close()
    slog(uid, "register")
    return jsonify(ok=True)

@app.route("/login", methods=["POST"])
@limited("login", 10, 60)
def login():
    d = request.get_json(force=True, silent=True) or {}
    nick = (d.get("nick") or "").strip()
    pw = d.get("password") or ""
    conn = get_conn()
    u = conn.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not u:
        conn.close(); return jsonify(ok=False, error="Неверный ник или пароль"), 401
    if u["locked_until"] and u["locked_until"] > time.time():
        conn.close()
        return jsonify(ok=False, error="Аккаунт временно заблокирован. Попробуй позже", locked=True), 423
    if not bcrypt.checkpw(pw.encode(), u["password_hash"].encode()):
        n = (u["failed_attempts"] or 0) + 1
        locked = n >= MAX_ATTEMPTS
        conn.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                     (0 if locked else n, time.time() + LOCK_SECONDS if locked else u["locked_until"], u["id"]))
        conn.commit(); conn.close()
        slog(u["id"], "login_failed")
        if locked: slog(u["id"], "account_locked")
        err = "Аккаунт временно заблокирован" if locked else "Неверный ник или пароль"
        return jsonify(ok=False, error=err, locked=locked,
                       has_recovery=bool(u["recovery_code_hash"])), 401
    conn.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (u["id"],))
    raw = os.urandom(32).hex()
    th = hashlib.sha256(raw.encode()).hexdigest()
    dev = (request.headers.get("User-Agent") or "?")[:60]
    conn.execute("INSERT INTO sessions(user_id,token_hash,device,expires_at) VALUES(?,?,?,?)",
                 (u["id"], th, dev, time.time() + SESSION_DAYS * 86400))
    conn.commit(); conn.close()
    slog(u["id"], "login")
    return jsonify(ok=True, token=raw, user=urow(u))

@app.route("/recover", methods=["POST"])
@limited("recover", 5, 300)
def recover():
    d = request.get_json(force=True, silent=True) or {}
    nick = (d.get("nick") or "").strip()
    code = d.get("code") or ""
    conn = get_conn()
    u = conn.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not u or not u["recovery_code_hash"] or not bcrypt.checkpw(code.encode(), u["recovery_code_hash"].encode()):
        conn.close(); return jsonify(ok=False, error="Не совпало: ник или код"), 401
    raw = os.urandom(32).hex()
    th = hashlib.sha256(raw.encode()).hexdigest()
    dev = (request.headers.get("User-Agent") or "?")[:60]
    conn.execute("INSERT INTO sessions(user_id,token_hash,device,expires_at) VALUES(?,?,?,?)",
                 (u["id"], th, dev, time.time() + SESSION_DAYS * 86400))
    conn.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (u["id"],))
    conn.commit(); conn.close()
    slog(u["id"], "login_recovery")
    return jsonify(ok=True, token=raw, user=urow(u))

@app.route("/me", methods=["GET"])
def me():
    u, err = need_auth()
    if err: return err
    return jsonify(ok=True, user=urow(u))

@app.route("/logout", methods=["POST"])
def logout():
    u, err = need_auth()
    if err: return err
    h = request.headers.get("Authorization", "")
    th = hashlib.sha256(h[7:].encode()).hexdigest()
    conn = get_conn()
    conn.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
    conn.commit(); conn.close()
    return jsonify(ok=True)

# ---------- PROFILE / SECURITY ----------
@app.route("/profile/password", methods=["POST"])
def profile_password():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    conn = get_conn()
    if not bcrypt.checkpw((d.get("current_password") or "").encode(), u["password_hash"].encode()):
        conn.close(); return jsonify(ok=False, error="Текущий пароль неверный"), 400
    new = d.get("new_password") or ""
    if len(new) < 8 or not any(c.isdigit() for c in new) or not any(c.isalpha() for c in new):
        conn.close(); return jsonify(ok=False, error="Новый пароль: минимум 8 символов, буквы и цифры"), 400
    conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                 (bcrypt.hashpw(new.encode(), bcrypt.gensalt()).decode(), u["id"]))
    conn.commit(); conn.close()
    slog(u["id"], "password_changed")
    return jsonify(ok=True)

@app.route("/profile/recovery", methods=["POST"])
def profile_recovery():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    code = (d.get("recovery_code") or "").strip()
    if len(code) < 10:
        return jsonify(ok=False, error="Секретный код: минимум 10 символов"), 400
    conn = get_conn()
    if not bcrypt.checkpw((d.get("current_password") or "").encode(), u["password_hash"].encode()):
        conn.close(); return jsonify(ok=False, error="Текущий пароль неверный"), 400
    conn.execute("UPDATE users SET recovery_code_hash=? WHERE id=?",
                 (bcrypt.hashpw(code.encode(), bcrypt.gensalt()).decode(), u["id"]))
    conn.commit(); conn.close()
    slog(u["id"], "recovery_changed")
    return jsonify(ok=True)

@app.route("/profile/privacy", methods=["POST"])
def profile_privacy():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    mode = d.get("group_add_mode")
    if mode not in ("nobody", "friends"):
        return jsonify(ok=False, error="Неизвестный режим"), 400
    conn = get_conn()
    conn.execute("UPDATE users SET group_add_mode=? WHERE id=?", (mode, u["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/security/sessions", methods=["GET"])
def sec_sessions():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    h = request.headers.get("Authorization", "")
    cur_th = hashlib.sha256(h[7:].encode()).hexdigest()
    rows = conn.execute("SELECT id,device,created_at,last_seen FROM sessions WHERE user_id=? AND (expires_at IS NULL OR expires_at>?) ORDER BY id DESC",
                        (u["id"], time.time())).fetchall()
    out = [{"id": r["id"], "device": r["device"], "created_at": r["created_at"],
            "last_seen": r["last_seen"], "current": r["token_hash"] == cur_th} for r in rows]
    conn.close()
    return jsonify(ok=True, sessions=out)

@app.route("/security/sessions/<int:sid>/revoke", methods=["POST"])
def sec_revoke(sid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    conn.execute("DELETE FROM sessions WHERE id=? AND user_id=?", (sid, u["id"]))
    conn.commit(); conn.close()
    slog(u["id"], "session_revoked")
    return jsonify(ok=True)

@app.route("/security/revoke-all", methods=["POST"])
def sec_revoke_all():
    u, err = need_auth()
    if err: return err
    h = request.headers.get("Authorization", "")
    th = hashlib.sha256(h[7:].encode()).hexdigest()
    conn = get_conn()
    conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (u["id"], th))
    conn.commit(); conn.close()
    slog(u["id"], "sessions_revoked_all")
    return jsonify(ok=True)

@app.route("/security/log", methods=["GET"])
def sec_log():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    rows = conn.execute("SELECT event,ip,created_at FROM security_log WHERE user_id=? ORDER BY id DESC LIMIT 50",
                        (u["id"],)).fetchall()
    conn.close()
    return jsonify(ok=True, log=[dict(r) for r in rows])

# ---------- USERS / FRIENDS ----------
@app.route("/users/search", methods=["GET"])
@limited("search", 30, 60)
def users_search():
    u, err = need_auth()
    if err: return err
    q = (request.args.get("q") or "").strip().lower()
    if len(q) < 1:
        return jsonify(ok=True, users=[])
    q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    conn = get_conn()
    rows = conn.execute("SELECT id,nick FROM users WHERE lower(nick) LIKE ? ESCAPE '\\' AND id!=? LIMIT 10",
                        (f"%{q}%", u["id"])).fetchall()
    fr = {r["friend_id"] for r in conn.execute("SELECT friend_id FROM friends WHERE user_id=?", (u["id"],))}
    out = [{"id": r["id"], "nick": r["nick"], "is_friend": r["id"] in fr} for r in rows]
    conn.close()
    return jsonify(ok=True, users=out)

@app.route("/friends", methods=["GET"])
def friends_list():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    rows = conn.execute("""SELECT users.id,users.nick FROM friends
        JOIN users ON users.id=friends.friend_id WHERE friends.user_id=? ORDER BY users.nick""", (u["id"],)).fetchall()
    conn.close()
    return jsonify(ok=True, friends=[dict(r) for r in rows])

@app.route("/friends/requests", methods=["GET"])
def friend_requests():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    inc = conn.execute("""SELECT friend_requests.id AS rid, users.id, users.nick FROM friend_requests
        JOIN users ON users.id=friend_requests.from_id WHERE to_id=? AND status='pending'""", (u["id"],)).fetchall()
    outg = conn.execute("""SELECT friend_requests.id AS rid, users.id, users.nick FROM friend_requests
        JOIN users ON users.id=friend_requests.to_id WHERE from_id=? AND status='pending'""", (u["id"],)).fetchall()
    conn.close()
    return jsonify(ok=True, incoming=[dict(r) for r in inc], outgoing=[dict(r) for r in outg])

@app.route("/friends/requests", methods=["POST"])
@limited("friendreq", 10, 60)
def friend_request_send():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    nick = (d.get("nick") or "").strip()
    conn = get_conn()
    t = conn.execute("SELECT id FROM users WHERE nick=?", (nick,)).fetchone()
    if not t or t["id"] == u["id"]:
        conn.close(); return jsonify(ok=False, error="Пользователь не найден"), 404
    if conn.execute("SELECT id FROM friends WHERE user_id=? AND friend_id=?", (u["id"], t["id"])).fetchone():
        conn.close(); return jsonify(ok=False, error="Уже друзья"), 400
    if conn.execute("SELECT id FROM friend_requests WHERE from_id=? AND to_id=? AND status='pending'", (u["id"], t["id"])).fetchone():
        conn.close(); return jsonify(ok=False, error="Заявка уже отправлена"), 400
    back = conn.execute("SELECT id FROM friend_requests WHERE from_id=? AND to_id=? AND status='pending'", (t["id"], u["id"])).fetchone()
    if back:
        conn.execute("UPDATE friend_requests SET status='accepted' WHERE id=?", (back["id"],))
        conn.execute("INSERT INTO friends(user_id,friend_id) VALUES(?,?)", (u["id"], t["id"]))
        conn.execute("INSERT INTO friends(user_id,friend_id) VALUES(?,?)", (t["id"], u["id"]))
        conn.commit(); conn.close()
        return jsonify(ok=True, accepted=True)
    conn.execute("INSERT INTO friend_requests(from_id,to_id) VALUES(?,?)", (u["id"], t["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/friends/requests/<int:rid>/accept", methods=["POST"])
def friend_accept(rid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    r = conn.execute("SELECT * FROM friend_requests WHERE id=? AND to_id=? AND status='pending'", (rid, u["id"])).fetchone()
    if not r:
        conn.close(); return jsonify(ok=False, error="Заявка не найдена"), 404
    conn.execute("UPDATE friend_requests SET status='accepted' WHERE id=?", (rid,))
    conn.execute("INSERT INTO friends(user_id,friend_id) VALUES(?,?)", (u["id"], r["from_id"]))
    conn.execute("INSERT INTO friends(user_id,friend_id) VALUES(?,?)", (r["from_id"], u["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/friends/requests/<int:rid>/decline", methods=["POST"])
def friend_decline(rid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    conn.execute("UPDATE friend_requests SET status='declined' WHERE id=? AND to_id=?", (rid, u["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/friends/<int:fid>", methods=["DELETE"])
def friend_delete(fid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    conn.execute("DELETE FROM friends WHERE user_id=? AND friend_id=?", (u["id"], fid))
    conn.execute("DELETE FROM friends WHERE user_id=? AND friend_id=?", (fid, u["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

# ---------- CHATS ----------
def chat_of(a, b):
    return (a, b) if a < b else (b, a)

@app.route("/chats", methods=["GET"])
def chats_list():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    rows = conn.execute("""SELECT chats.id, users.id AS uid, users.nick,
        (SELECT MAX(id) FROM messages m WHERE m.chat_type='dm' AND m.chat_id=chats.id) AS last_id
        FROM chats JOIN users ON (users.id=chats.user1_id OR users.id=chats.user2_id)
        WHERE (chats.user1_id=? OR chats.user2_id=?) AND users.id!=?""", (u["id"], u["id"], u["id"])).fetchall()
    out = []
    for r in rows:
        rd = conn.execute("SELECT last_read_id FROM chat_reads WHERE chat_id=? AND user_id=?", (r["id"], u["id"])).fetchone()
        lr = rd["last_read_id"] if rd else 0
        cnt = conn.execute("SELECT COUNT(*) c FROM messages WHERE chat_type='dm' AND chat_id=? AND id>? AND sender_id!=? AND deleted=0",
                           (r["id"], lr, u["id"])).fetchone()["c"]
        last = conn.execute("SELECT content,sender_id,created_at FROM messages WHERE id=?", (r["last_id"],)).fetchone() if r["last_id"] else None
        out.append({"id": r["id"], "friend_id": r["uid"], "nick": r["nick"], "unread": cnt,
                    "last": dec(last["content"]) if last and not last["deleted"] else ("" if last else ""),
                    "last_time": last["created_at"] if last else "", "last_mine": bool(last and last["sender_id"] == u["id"])})
    out.sort(key=lambda x: x["last_time"] or "", reverse=True)
    conn.close()
    return jsonify(ok=True, chats=out)

@app.route("/chats", methods=["POST"])
def chat_create():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    fid = d.get("friend_id")
    conn = get_conn()
    fr = conn.execute("SELECT id FROM friends WHERE user_id=? AND friend_id=?", (u["id"], fid)).fetchone()
    if not fr:
        conn.close(); return jsonify(ok=False, error="Можно открыть чат только с другом"), 400
    a, b = chat_of(u["id"], fid)
    row = conn.execute("SELECT id FROM chats WHERE (user1_id=? AND user2_id=?)", (a, b)).fetchone()
    if row:
        cid = row["id"]
    else:
        cid = conn.execute("INSERT INTO chats(user1_id,user2_id) VALUES(?,?)", (a, b)).lastrowid
        conn.commit()
    conn.close()
    return jsonify(ok=True, chat_id=cid)

@app.route("/chats/<int:cid>/messages", methods=["GET"])
def chat_messages(cid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    c = conn.execute("SELECT * FROM chats WHERE id=?", (cid,)).fetchone()
    if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
        conn.close(); return jsonify(ok=False, error="Это не твой чат"), 403
    rows = conn.execute("SELECT * FROM messages WHERE chat_type='dm' AND chat_id=? ORDER BY id DESC LIMIT 100", (cid,)).fetchall()
    hid = {r["message_id"] for r in conn.execute("SELECT message_id FROM message_hidden WHERE user_id=?", (u["id"],))}
    mx = conn.execute("SELECT MAX(id) m FROM messages WHERE chat_type='dm' AND chat_id=?", (cid,)).fetchone()["m"]
    conn.execute("INSERT INTO chat_reads(chat_id,user_id,last_read_id) VALUES(?,?,?) "
                 "ON CONFLICT(chat_id,user_id) DO UPDATE SET last_read_id=excluded.last_read_id", (cid, u["id"], mx or 0))
    conn.commit(); conn.close()
    out = []
    for r in reversed(rows):
        if r["id"] in hid: continue
        out.append(msgr(r, u["id"]))
    return jsonify(ok=True, messages=out)

def msgr(r, uid):
    fwd = None
    if r["forwarded_from_id"]:
        conn = get_conn()
        s = conn.execute("SELECT nick FROM users WHERE id=?", (r["forwarded_from_id"],)).fetchone()
        conn.close()
        fwd = s["nick"] if s else "?"
    rxs = {}
    for rx in get_conn().execute("SELECT emoji,COUNT(*) c,MAX(user_id=?) mine FROM reactions WHERE message_id=? GROUP BY emoji", (uid, r["id"])).fetchall():
        rxs[rx["emoji"]] = {"count": rx["c"], "mine": bool(rx["mine"])}
    return {"id": r["id"], "sender_id": r["sender_id"], "mine": r["sender_id"] == uid,
            "content": "" if r["deleted"] else dec(r["content"] or ""), "deleted": bool(r["deleted"]),
            "edited": bool(r["edited"]), "forwarded_from": fwd, "reactions": rxs,
            "created_at": r["created_at"], "type": r["content_type"]}

@app.route("/messages", methods=["POST"])
@limited("send", 20, 10)
def send_message():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    content = (d.get("content") or "").strip()
    chat_type = d.get("chat_type", "dm")
    cid = d.get("chat_id")
    if not content:
        return jsonify(ok=False, error="Пустое сообщение"), 400
    if len(content) > 2000:
        return jsonify(ok=False, error="Максимум 2000 символов"), 400
    conn = get_conn()
    if chat_type == "dm":
        c = conn.execute("SELECT * FROM chats WHERE id=?", (cid,)).fetchone()
        if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
            conn.close(); return jsonify(ok=False, error="Это не твой чат"), 403
    else:
        m = conn.execute("SELECT * FROM group_members WHERE group_id=? AND user_id=?", (cid, u["id"])).fetchone()
        if not m:
            conn.close(); return jsonify(ok=False, error="Ты не в этой группе"), 403
    cur = conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content) VALUES(?,?,?,?)",
                       (chat_type, cid, u["id"], enc(content)))
    mid = cur.lastrowid
    if chat_type == "dm":
        conn.execute("INSERT INTO chat_reads(chat_id,user_id,last_read_id) VALUES(?,?,?) "
                     "ON CONFLICT(chat_id,user_id) DO UPDATE SET last_read_id=excluded.last_read_id", (cid, u["id"], mid))
    else:
        conn.execute("UPDATE group_members SET last_read_id=? WHERE group_id=? AND user_id=?", (mid, cid, u["id"]))
    conn.commit()
    row = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    conn.close()
    return jsonify(ok=True, message=msgr(row, u["id"]))

def can_touch(msg, u):
    return msg["sender_id"] == u["id"]

@app.route("/messages/<int:mid>/edit", methods=["POST"])
def edit_message(mid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    conn = get_conn()
    msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not msg or msg["deleted"] or msg["content_type"] == "system":
        conn.close(); return jsonify(ok=False, error="Сообщение нельзя изменить"), 400
    if msg["sender_id"] != u["id"]:
        conn.close(); return jsonify(ok=False, error="Редактировать можно только свои сообщения"), 403
    content = (d.get("content") or "").strip()
    if not content:
        conn.close(); return jsonify(ok=False, error="Пустое сообщение"), 400
    conn.execute("UPDATE messages SET content=?, edited=1 WHERE id=?", (enc(content), mid))
    conn.commit()
    row = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    conn.close()
    return jsonify(ok=True, message=msgr(row, u["id"]))

@app.route("/messages/<int:mid>/delete", methods=["POST"])
def delete_message(mid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    mode = d.get("mode", "me")
    conn = get_conn()
    msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not msg or msg["deleted"]:
        conn.close(); return jsonify(ok=False, error="Сообщение не найдено"), 404
    if msg["content_type"] == "system":
        conn.close(); return jsonify(ok=False, error="Системные сообщения нельзя удалить"), 400
    if msg["chat_type"] == "dm":
        c = conn.execute("SELECT * FROM chats WHERE id=?", (msg["chat_id"],)).fetchone()
        if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
            conn.close(); return jsonify(ok=False, error="Нет доступа"), 403
    else:
        gm = conn.execute("SELECT * FROM group_members WHERE group_id=? AND user_id=?", (msg["chat_id"], u["id"])).fetchone()
        if not gm:
            conn.close(); return jsonify(ok=False, error="Нет доступа"), 403
    if mode == "all":
        if msg["sender_id"] != u["id"]:
            conn.close(); return jsonify(ok=False, error="Удалить у всех может только автор"), 403
        conn.execute("UPDATE messages SET deleted=1 WHERE id=?", (mid,))
        conn.execute("DELETE FROM reactions WHERE message_id=?", (mid,))
    else:
        conn.execute("INSERT INTO message_hidden(message_id,user_id) VALUES(?,?)", (mid, u["id"]))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/messages/<int:mid>/react", methods=["POST"])
@limited("react", 40, 60)
def react(mid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    emoji = d.get("emoji")
    if emoji not in EMOJI_WHITELIST:
        return jsonify(ok=False, error="Такая реакция не поддерживается"), 400
    conn = get_conn()
    msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not msg:
        conn.close(); return jsonify(ok=False, error="Сообщение не найдено"), 404
    if msg["chat_type"] == "dm":
        c = conn.execute("SELECT * FROM chats WHERE id=?", (msg["chat_id"],)).fetchone()
        if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
            conn.close(); return jsonify(ok=False, error="Нет доступа"), 403
    else:
        if not conn.execute("SELECT id FROM group_members WHERE group_id=? AND user_id=?", (msg["chat_id"], u["id"])).fetchone():
            conn.close(); return jsonify(ok=False, error="Нет доступа"), 403
    ex = conn.execute("SELECT id FROM reactions WHERE message_id=? AND user_id=? AND emoji=?", (mid, u["id"], emoji)).fetchone()
    if ex:
        conn.execute("DELETE FROM reactions WHERE id=?", (ex["id"],))
    else:
        conn.execute("INSERT INTO reactions(message_id,user_id,emoji) VALUES(?,?,?)", (mid, u["id"], emoji))
    conn.commit()
    row = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    conn.close()
    return jsonify(ok=True, message=msgr(row, u["id"]))

@app.route("/messages/forward", methods=["POST"])
@limited("fwd", 20, 60)
def forward():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    ids = d.get("message_ids") or []
    target = d.get("target_chat_id")
    ctype = d.get("target_type", "dm")
    if not ids or len(ids) > 10:
        return jsonify(ok=False, error="Выбери от 1 до 10 сообщений"), 400
    conn = get_conn()
    if ctype == "dm":
        c = conn.execute("SELECT * FROM chats WHERE id=?", (target,)).fetchone()
        if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
            conn.close(); return jsonify(ok=False, error="Нет прав для отправки в этот чат"), 403
    else:
        if not conn.execute("SELECT id FROM group_members WHERE group_id=? AND user_id=?", (target, u["id"])).fetchone():
            conn.close(); return jsonify(ok=False, error="Нет прав для отправки в этот чат"), 403
    out = []
    for mid in ids:
        msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
        if not msg or msg["deleted"] or msg["content_type"] == "system":
            conn.close(); return jsonify(ok=False, error="Нельзя пересылать системные сообщения"), 400
        if msg["chat_type"] == "dm":
            c = conn.execute("SELECT * FROM chats WHERE id=?", (msg["chat_id"],)).fetchone()
            if not c or u["id"] not in (c["user1_id"], c["user2_id"]):
                conn.close(); return jsonify(ok=False, error="Нет доступа к исходному сообщению"), 403
        else:
            if not conn.execute("SELECT id FROM group_members WHERE group_id=? AND user_id=?", (msg["chat_id"], u["id"])).fetchone():
                conn.close(); return jsonify(ok=False, error="Нет доступа к исходному сообщению"), 403
    for mid in ids:
        msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
        cur = conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,forwarded_from_id) VALUES(?,?,?,?,?)",
                           (ctype, target, u["id"], msg["content"], msg["sender_id"]))
        out.append(cur.lastrowid)
    conn.commit(); conn.close()
    return jsonify(ok=True, ids=out)

# ---------- GROUPS ----------
def perm_def():
    return {"can_add_members": True, "can_kick": True, "can_delete_others": False,
            "can_see_invite": True, "can_rename": False}

def gpairs(g):
    try: p = json.loads(g["admin_permissions"] or "{}")
    except Exception: p = {}
    base = perm_def(); base.update(p)
    return base

def gctx(conn, gid, u):
    grp = conn.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
    if not grp: return None, None, (jsonify(ok=False, error="Группа не найдена"), 404)
    mem = conn.execute("SELECT * FROM group_members WHERE group_id=? AND user_id=?", (gid, u["id"])).fetchone()
    if not mem: return grp, None, (jsonify(ok=False, error="Ты не участник этой группы"), 403)
    return grp, mem, None

@app.route("/groups", methods=["GET"])
def groups_list():
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    rows = conn.execute("""SELECT groups.id, groups.name, group_members.role, group_members.title,
        (SELECT MAX(id) FROM messages m WHERE m.chat_type='group' AND m.chat_id=groups.id) AS last_id
        FROM groups JOIN group_members ON group_members.group_id=groups.id
        WHERE group_members.user_id=?""", (u["id"],)).fetchall()
    out = []
    for r in rows:
        lr = conn.execute("SELECT last_read_id FROM group_members WHERE group_id=? AND user_id=?", (r["id"], u["id"])).fetchone()["last_read_id"]
        cnt = conn.execute("SELECT COUNT(*) c FROM messages WHERE chat_type='group' AND chat_id=? AND id>? AND sender_id!=? AND deleted=0",
                           (r["id"], lr, u["id"])).fetchone()["c"]
        last = conn.execute("SELECT content,sender_id,created_at FROM messages WHERE id=?", (r["last_id"],)).fetchone() if r["last_id"] else None
        sn = conn.execute("SELECT nick FROM users WHERE id=?", (last["sender_id"],)).fetchone()["nick"] if last else ""
        out.append({"id": r["id"], "name": r["name"], "role": r["role"], "title": r["title"],
                    "unread": cnt, "last": dec(last["content"]) if last and not last["deleted"] else ("" if last else ""),
                    "last_time": last["created_at"] if last else "",
                    "last_who": sn if last else ""})
    out.sort(key=lambda x: x["last_time"] or "", reverse=True)
    conn.close()
    return jsonify(ok=True, groups=out)

@app.route("/groups", methods=["POST"])
@limited("groupcreate", 5, 60)
def group_create():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    name = (d.get("name") or "").strip()
    if not (1 <= len(name) <= 40):
        return jsonify(ok=False, error="Название группы: 1–40 символов"), 400
    code = os.urandom(4).hex().upper()[:8]
    conn = get_conn()
    gid = conn.execute("INSERT INTO groups(name,owner_id,invite_code,admin_permissions) VALUES(?,?,?,?)",
                       (name, u["id"], code, json.dumps(perm_def()))).lastrowid
    conn.execute("INSERT INTO group_members(group_id,user_id,role) VALUES(?,?,'owner')", (gid, u["id"]))
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'Группа создана','system')",
                 (gid, u["id"], enc(f"{u['nick']} создал группу «{name}»")))
    conn.commit(); conn.close()
    return jsonify(ok=True, group_id=gid, invite_code=code)

@app.route("/groups/join", methods=["POST"])
def group_join():
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    code = (d.get("code") or "").strip().upper()
    conn = get_conn()
    g = conn.execute("SELECT * FROM groups WHERE invite_code=?", (code,)).fetchone()
    if not g:
        conn.close(); return jsonify(ok=False, error="Код не найден"), 404
    cnt = conn.execute("SELECT COUNT(*) c FROM group_members WHERE group_id=?", (g["id"],)).fetchone()["c"]
    if cnt >= GROUP_LIMIT:
        conn.close(); return jsonify(ok=False, error="Группа переполнена"), 400
    if conn.execute("SELECT id FROM group_members WHERE group_id=? AND user_id=?", (g["id"], u["id"])).fetchone():
        conn.close(); return jsonify(ok=False, error="Ты уже в этой группе"), 400
    conn.execute("INSERT INTO group_members(group_id,user_id,role) VALUES(?,?,'member')", (g["id"], u["id"]))
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                 (g["id"], u["id"], enc(f"{u['nick']} присоединился по коду")))
    conn.commit(); conn.close()
    return jsonify(ok=True, group_id=g["id"], name=g["name"])

@app.route("/groups/<int:gid>/messages", methods=["GET"])
def group_messages(gid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    rows = conn.execute("SELECT * FROM messages WHERE chat_type='group' AND chat_id=? ORDER BY id DESC LIMIT 100", (gid,)).fetchall()
    mx = conn.execute("SELECT MAX(id) m FROM messages WHERE chat_type='group' AND chat_id=?", (gid,)).fetchone()["m"]
    conn.execute("UPDATE group_members SET last_read_id=? WHERE group_id=? AND user_id=?", (mx or 0, gid, u["id"]))
    conn.commit()
    members = {r["id"]: r["nick"] for r in conn.execute("SELECT users.id,users.nick FROM group_members JOIN users ON users.id=group_members.user_id WHERE group_members.group_id=?", (gid,))}
    conn.close()
    out = []
    for r in reversed(rows):
        item = msgr(r, u["id"])
        item["sender_nick"] = members.get(r["sender_id"], "?")
        out.append(item)
    return jsonify(ok=True, messages=out)

@app.route("/groups/<int:gid>/members", methods=["GET"])
def group_members(gid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    rows = conn.execute("""SELECT group_members.user_id, group_members.role, group_members.title, group_members.joined_at,
        users.nick FROM group_members JOIN users ON users.id=group_members.user_id WHERE group_id=? ORDER BY
        CASE group_members.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, group_members.joined_at""", (gid,)).fetchall()
    perms = gpairs(grp)
    out = [{"user_id": r["user_id"], "nick": r["nick"], "role": r["role"], "title": r["title"],
            "joined_at": r["joined_at"]} for r in rows]
    conn.close()
    return jsonify(ok=True, members=out, perms=perms, my_role=mem["role"], my_title=mem["title"])

@app.route("/groups/<int:gid>/members", methods=["POST"])
def group_add_member(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    nick = (d.get("nick") or "").strip()
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    perms = gpairs(grp)
    if mem["role"] != "owner" and not (mem["role"] == "admin" and perms["can_add_members"]):
        conn.close(); return jsonify(ok=False, error="Недостаточно прав"), 403
    t = conn.execute("SELECT * FROM users WHERE nick=?", (nick,)).fetchone()
    if not t:
        conn.close(); return jsonify(ok=False, error="Пользователь не найден"), 404
    if conn.execute("SELECT id FROM group_members WHERE group_id=? AND user_id=?", (gid, t["id"])).fetchone():
        conn.close(); return jsonify(ok=False, error="Уже в группе"), 400
    if t["group_add_mode"] == "nobody":
        conn.close(); return jsonify(ok=False, error=f"{t['nick']} запретил добавлять его в группы — он может вступить сам по коду"), 403
    if t["group_add_mode"] == "friends" and not conn.execute("SELECT id FROM friends WHERE user_id=? AND friend_id=?", (t["id"], u["id"])).fetchone():
        conn.close(); return jsonify(ok=False, error=f"{t['nick']} разрешает добавлять в группы только своим друзьям"), 403
    cnt = conn.execute("SELECT COUNT(*) c FROM group_members WHERE group_id=?", (gid,)).fetchone()["c"]
    if cnt >= GROUP_LIMIT:
        conn.close(); return jsonify(ok=False, error="Группа переполнена"), 400
    conn.execute("INSERT INTO group_members(group_id,user_id,role) VALUES(?,?,'member')", (gid, t["id"]))
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                 (gid, u["id"], enc(f"{u['nick']} добавил {t['nick']}")))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/members/<int:uid>", methods=["DELETE"])
def group_kick(gid, uid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    target = conn.execute("SELECT * FROM group_members WHERE group_id=? AND user_id=?", (gid, uid)).fetchone()
    if not target:
        conn.close(); return jsonify(ok=False, error="Участник не найден"), 404
    perms = gpairs(grp)
    ok = False
    if mem["role"] == "owner":
        ok = True
    elif mem["role"] == "admin" and perms["can_kick"] and target["role"] == "member":
        ok = True
    if not ok:
        conn.close(); return jsonify(ok=False, error="Недостаточно прав"), 403
    if target["role"] == "owner":
        conn.close(); return jsonify(ok=False, error="Владельца исключить нельзя"), 400
    tn = conn.execute("SELECT nick FROM users WHERE id=?", (uid,)).fetchone()["nick"]
    conn.execute("DELETE FROM group_members WHERE group_id=? AND user_id=?", (gid, uid))
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                 (gid, u["id"], enc(f"{u['nick']} исключил {tn}")))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/leave", methods=["POST"])
def group_leave(gid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    conn.execute("DELETE FROM group_members WHERE group_id=? AND user_id=?", (gid, u["id"]))
    if mem["role"] == "owner":
        nxt = conn.execute("SELECT user_id FROM group_members WHERE group_id=? AND role='admin' ORDER BY joined_at LIMIT 1", (gid,)).fetchone()
        if nxt:
            conn.execute("UPDATE group_members SET role='owner', title='' WHERE group_id=? AND user_id=?", (gid, nxt["user_id"]))
            conn.execute("UPDATE groups SET owner_id=? WHERE id=?", (nxt["user_id"], gid))
            nn = conn.execute("SELECT nick FROM users WHERE id=?", (nxt["user_id"],)).fetchone()["nick"]
            conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                         (gid, u["id"], enc(f"{u['nick']} покинул группу. Новый владелец: {nn}")))
            newowner = nxt["user_id"]
        else:
            conn.execute("DELETE FROM messages WHERE chat_type='group' AND chat_id=?", (gid,))
            conn.execute("DELETE FROM groups WHERE id=?", (gid,))
            conn.commit(); conn.close()
            return jsonify(ok=True, deleted=True)
    else:
        conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                     (gid, u["id"], enc(f"{u['nick']} покинул группу")))
        newowner = None
    conn.commit(); conn.close()
    return jsonify(ok=True, new_owner=newowner)

@app.route("/groups/<int:gid>/promote", methods=["POST"])
def group_promote(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    uid = d.get("user_id")
    title = (d.get("title") or "").strip()
    if len(title) > 20:
        return jsonify(ok=False, error="Звание: до 20 символов"), 400
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    if mem["role"] != "owner":
        conn.close(); return jsonify(ok=False, error="Роли меняет только владелец"), 403
    t = conn.execute("SELECT * FROM group_members WHERE group_id=? AND user_id=?", (gid, uid)).fetchone()
    if not t or t["role"] == "owner":
        conn.close(); return jsonify(ok=False, error="Нельзя назначить"), 400
    conn.execute("UPDATE group_members SET role='admin', title=? WHERE group_id=? AND user_id=?", (title, gid, uid))
    tn = conn.execute("SELECT nick FROM users WHERE id=?", (uid,)).fetchone()["nick"]
    label = title or "админом"
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                 (gid, u["id"], enc(f"{u['nick']} назначил {tn} {label}")))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/demote", methods=["POST"])
def group_demote(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    uid = d.get("user_id")
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    if mem["role"] != "owner":
        conn.close(); return jsonify(ok=False, error="Роли меняет только владелец"), 403
    conn.execute("UPDATE group_members SET role='member', title='' WHERE group_id=? AND user_id=? AND role='admin'", (gid, uid))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/title", methods=["POST"])
def group_title(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    uid = d.get("user_id")
    title = (d.get("title") or "").strip()[:20]
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    if mem["role"] != "owner":
        conn.close(); return jsonify(ok=False, error="Менять звания может только владелец"), 403
    conn.execute("UPDATE group_members SET title=? WHERE group_id=? AND user_id=? AND role='admin'", (title, gid, uid))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/rename", methods=["POST"])
def group_rename(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    name = (d.get("name") or "").strip()
    if not (1 <= len(name) <= 40):
        return jsonify(ok=False, error="Название: 1–40 символов"), 400
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    perms = gpairs(grp)
    if mem["role"] != "owner" and not (mem["role"] == "admin" and perms["can_rename"]):
        conn.close(); return jsonify(ok=False, error="Недостаточно прав"), 403
    conn.execute("UPDATE groups SET name=? WHERE id=?", (name, gid))
    conn.execute("INSERT INTO messages(chat_type,chat_id,sender_id,content,content_type) VALUES('group',?,?,'','system')",
                 (gid, u["id"], enc(f"{u['nick']} переименовал группу в «{name}»")))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/groups/<int:gid>/permissions", methods=["POST"])
def group_permissions(gid):
    u, err = need_auth()
    if err: return err
    d = request.get_json(force=True, silent=True) or {}
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    if mem["role"] != "owner":
        conn.close(); return jsonify(ok=False, error="Менять права может только владелец"), 403
    perms = perm_def()
    for k in perms:
        if k in d: perms[k] = bool(d[k])
    conn.execute("UPDATE groups SET admin_permissions=? WHERE id=?", (json.dumps(perms), gid))
    conn.commit(); conn.close()
    return jsonify(ok=True, perms=perms)

@app.route("/groups/<int:gid>/invite", methods=["GET"])
def group_invite(gid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    perms = gpairs(grp)
    if mem["role"] != "owner" and not (mem["role"] == "admin" and perms["can_see_invite"]):
        conn.close(); return jsonify(ok=False, error="Недостаточно прав"), 403
    conn.close()
    return jsonify(ok=True, invite_code=grp["invite_code"])

@app.route("/groups/<int:gid>", methods=["DELETE"])
def group_delete(gid):
    u, err = need_auth()
    if err: return err
    conn = get_conn()
    grp, mem, error = gctx(conn, gid, u)
    if error: conn.close(); return error
    if mem["role"] != "owner":
        conn.close(); return jsonify(ok=False, error="Удалить группу может только владелец"), 403
    conn.execute("DELETE FROM messages WHERE chat_type='group' AND chat_id=?", (gid,))
    conn.execute("DELETE FROM group_members WHERE group_id=?", (gid,))
    conn.execute("DELETE FROM groups WHERE id=?", (gid,))
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.errorhandler(500)
def on_500(e):
    return jsonify(ok=False, error="Внутренняя ошибка сервера"), 500

if __name__ == "__main__":
    migrate()
    app.run(host="127.0.0.1", port=5000, debug=False)
