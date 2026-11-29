
import os
import re
import time
import secrets
import string
from collections import defaultdict

import bcrypt
from cryptography.fernet import Fernet
from flask import Flask, request, jsonify, session
from flask_cors import CORS

from database import get_connection, init_db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__, static_folder=None)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
)
CORS(app, supports_credentials=True,
     origins=["http://127.0.0.1:5500", "http://localhost:5500"])

# ---------- Шифрование переписки (Fernet) ----------
KEY_PATH = os.path.join(BASE_DIR, "secret.key")
if not os.path.exists(KEY_PATH):
    with open(KEY_PATH, "wb") as f:
        f.write(Fernet.generate_key())
with open(KEY_PATH, "rb") as f:
    fernet = Fernet(f.read())


def encrypt_text(text):
    return fernet.encrypt(text.encode("utf-8")).decode("utf-8")


def decrypt_text(token):
    try:
        return fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except Exception:
        return "[не удалось расшифровать]"


# ---------- Security-заголовки ----------
@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


# ---------- Rate limit ----------
_attempts = defaultdict(list)
RATE_LIMIT = 10
RATE_WINDOW = 60.0


def rate_limited():
    ip = request.remote_addr or "?"
    now = time.time()
    _attempts[ip] = [t for t in _attempts[ip] if now - t < RATE_WINDOW]
    return len(_attempts[ip]) >= RATE_LIMIT


def register_attempt():
    _attempts[request.remote_addr or "?"].append(time.time())


NICK_RE = re.compile(r"^[A-Za-zА-Яа-яЁё0-9_\-]{2,24}$")
ALLOWED_THEMES = {"terminal", "cyan", "pink", "blue", "red", "beet"}


def gen_invite_code():
    alphabet = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(8))


def hash_pw(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def check_pw(password, pw_hash):
    try:
        return bcrypt.checkpw(password.encode("utf-8"), pw_hash.encode("utf-8"))
    except Exception:
        return False


def current_user():
    if "user_id" not in session:
        return None
    conn = get_connection()
    row = conn.execute(
        "SELECT id, nick, status, accent_color, only_friends_can_dm, hide_status, hide_reads "
        "FROM users WHERE id=?", (session["user_id"],)
    ).fetchone()
    if row:
        conn.execute("UPDATE users SET last_seen=datetime('now','localtime') WHERE id=?", (row["id"],))
        conn.commit()
    conn.close()
    return row


def require_auth(fn):
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Требуется авторизация"}), 401
        return fn(user, *args, **kwargs)
    wrapper.__name__ = fn.__name__
    return wrapper


# ==================== АВТОРИЗАЦИЯ ====================

@app.post("/register")
def register():
    if rate_limited():
        return jsonify({"error": "Слишком много попыток. Подождите минуту."}), 429
    register_attempt()
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    password = data.get("password") or ""
    if not NICK_RE.match(nick):
        return jsonify({"error": "Ник: 2-24 символа, буквы, цифры, '_' и '-'"}), 400
    if len(password) < 6:
        return jsonify({"error": "Пароль - минимум 6 символов"}), 400
    conn = get_connection()
    if conn.execute("SELECT 1 FROM users WHERE nick=?", (nick,)).fetchone():
        conn.close()
        return jsonify({"error": "Такой ник уже занят"}), 409
    cur = conn.execute(
        "INSERT INTO users (nick, password_hash, accent_color) VALUES (?, ?, 'cyan')",
        (nick, hash_pw(password)),
    )
    uid = cur.lastrowid
    conn.commit()
    conn.close()
    session["user_id"] = uid
    session.permanent = True
    return jsonify({"success": True, "user_id": uid, "nick": nick})


@app.post("/login")
def login():
    if rate_limited():
        return jsonify({"error": "Слишком много попыток. Подождите минуту."}), 429
    register_attempt()
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    password = data.get("password") or ""
    conn = get_connection()
    row = conn.execute(
        "SELECT id, password_hash, recovery_code_hash FROM users WHERE nick=?", (nick,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Пользователь не найден"}), 404
    if not check_pw(password, row["password_hash"]):
        return jsonify({
            "error": "Неверный пароль",
            "has_recovery": bool(row["recovery_code_hash"]),
        }), 401
    session["user_id"] = row["id"]
    session.permanent = True
    return jsonify({"success": True, "user_id": row["id"], "nick": nick})


@app.post("/recover")
def recover():
    if rate_limited():
        return jsonify({"error": "Слишком много попыток. Подождите минуту."}), 429
    register_attempt()
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    code = data.get("code") or ""
    conn = get_connection()
    row = conn.execute(
        "SELECT id, recovery_code_hash FROM users WHERE nick=?", (nick,)
    ).fetchone()
    conn.close()
    if not row or not row["recovery_code_hash"]:
        return jsonify({"error": "Аккаунт с таким кодом не найден"}), 404
    if not check_pw(code, row["recovery_code_hash"]):
        return jsonify({"error": "Секретный код неверен"}), 401
    session["user_id"] = row["id"]
    session.permanent = True
    return jsonify({"success": True, "user_id": row["id"], "nick": nick})


@app.post("/logout")
def logout():
    session.pop("user_id", None)
    return jsonify({"success": True})


@app.get("/me")
@require_auth
def me(user):
    conn = get_connection()
    row = conn.execute(
        "SELECT id, nick, status, accent_color, only_friends_can_dm, hide_status, hide_reads, "
        "CASE WHEN recovery_code_hash IS NULL THEN 0 ELSE 1 END AS has_recovery "
        "FROM users WHERE id=?", (user["id"],)
    ).fetchone()
    conn.close()
    return jsonify({"user": dict(row)})


# ==================== ПРОФИЛЬ ====================

@app.put("/profile")
@require_auth
def update_profile(user):
    data = request.json or {}
    updates, params = [], []
    nick = data.get("nick")
    if nick is not None:
        nick = str(nick).strip()
        if not NICK_RE.match(nick):
            return jsonify({"error": "Ник: 2-24 символа, буквы, цифры, '_' и '-'"}), 400
        if nick != user["nick"]:
            conn = get_connection()
            if conn.execute("SELECT 1 FROM users WHERE nick=? AND id != ?",
                            (nick, user["id"])).fetchone():
                conn.close()
                return jsonify({"error": "Такой ник уже занят"}), 409
            conn.close()
            updates.append("nick=?")
            params.append(nick)
    if "status" in data:
        status = str(data.get("status") or "").strip()
        if len(status) > 100:
            return jsonify({"error": "Статус - до 100 символов"}), 400
        updates.append("status=?")
        params.append(status)
    theme = data.get("accent_color")
    if theme is not None:
        if theme not in ALLOWED_THEMES:
            return jsonify({"error": "Неизвестная тема"}), 400
        updates.append("accent_color=?")
        params.append(theme)
    for key in ("only_friends_can_dm", "hide_status", "hide_reads"):
        if key in data:
            updates.append(key + "=?")
            params.append(1 if data[key] else 0)
    if updates:
        params.append(user["id"])
        conn = get_connection()
        conn.execute("UPDATE users SET " + ", ".join(updates) + " WHERE id=?", params)
        conn.commit()
        conn.close()
    return jsonify({"success": True})


@app.post("/profile/password")
@require_auth
def change_password(user):
    data = request.json or {}
    old = data.get("old") or ""
    new = data.get("new") or ""
    if len(new) < 6:
        return jsonify({"error": "Новый пароль - минимум 6 символов"}), 400
    conn = get_connection()
    row = conn.execute("SELECT password_hash FROM users WHERE id=?", (user["id"],)).fetchone()
    if not check_pw(old, row["password_hash"]):
        conn.close()
        return jsonify({"error": "Старый пароль неверен"}), 403
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(new), user["id"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/profile/recovery")
@require_auth
def set_recovery(user):
    data = request.json or {}
    code = data.get("code") or ""
    password = data.get("password") or ""
    if len(code) < 10:
        return jsonify({"error": "Секретный код - минимум 10 символов"}), 400
    conn = get_connection()
    row = conn.execute("SELECT password_hash FROM users WHERE id=?", (user["id"],)).fetchone()
    if not check_pw(password, row["password_hash"]):
        conn.close()
        return jsonify({"error": "Пароль неверен - код не сохранён"}), 403
    conn.execute("UPDATE users SET recovery_code_hash=? WHERE id=?", (hash_pw(code), user["id"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


# ==================== ЛЮДИ И ДРУЗЬЯ ====================

@app.get("/users/search")
@require_auth
def users_search(user):
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        return jsonify({"users": []})
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, nick FROM users WHERE nick LIKE ? AND id != ? LIMIT 10",
        (q + "%", user["id"]),
    ).fetchall()
    conn.close()
    return jsonify({"users": [{"id": r["id"], "nick": r["nick"]} for r in rows]})


def _friends(conn, uid):
    return conn.execute(
        "SELECT DISTINCT u.id, u.nick, u.last_seen, u.hide_status FROM friends f "
        "JOIN users u ON (u.id = f.friend_id AND f.user_id = ?) OR (u.id = f.user_id AND f.friend_id = ?)",
        (uid, uid),
    ).fetchall()


@app.get("/friends")
@require_auth
def list_friends(user):
    conn = get_connection()
    rows = _friends(conn, user["id"])
    conn.close()
    return jsonify({"friends": [{"id": r["id"], "nick": r["nick"]} for r in rows]})


@app.post("/friends/request")
@require_auth
def friend_request(user):
    data = request.json or {}
    to_id = data.get("user_id")
    if not to_id or to_id == user["id"]:
        return jsonify({"error": "Некорректный запрос"}), 400
    conn = get_connection()
    if not conn.execute("SELECT id FROM users WHERE id=?", (to_id,)).fetchone():
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    dup = conn.execute(
        "SELECT 1 FROM friend_requests WHERE from_user=? AND to_user=? "
        "UNION SELECT 1 FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
        (user["id"], to_id, user["id"], to_id, to_id, user["id"]),
    ).fetchone()
    if dup:
        conn.close()
        return jsonify({"error": "Заявка уже отправлена или вы уже друзья"}), 409
    conn.execute("INSERT INTO friend_requests (from_user, to_user) VALUES (?, ?)",
                 (user["id"], to_id))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (to_id, "friend_request", "Пользователь %s хочет добавить вас в друзья" % user["nick"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True}), 201


@app.get("/friends/requests")
@require_auth
def incoming_requests(user):
    conn = get_connection()
    rows = conn.execute(
        "SELECT fr.id, u.id AS uid, u.nick FROM friend_requests fr "
        "JOIN users u ON u.id = fr.from_user WHERE fr.to_user = ?", (user["id"],)
    ).fetchall()
    conn.close()
    return jsonify({"requests": [{"id": r["id"], "uid": r["uid"], "nick": r["nick"]} for r in rows]})


@app.post("/friends/accept")
@require_auth
def accept_request(user):
    data = request.json or {}
    req_id = data.get("request_id")
    conn = get_connection()
    row = conn.execute("SELECT from_user, to_user FROM friend_requests WHERE id=?", (req_id,)).fetchone()
    if not row or row["to_user"] != user["id"]:
        conn.close()
        return jsonify({"error": "Заявка не найдена"}), 404
    conn.execute("INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?), (?, ?)",
                 (row["to_user"], row["from_user"], row["from_user"], row["to_user"]))
    conn.execute("DELETE FROM friend_requests WHERE id=?", (req_id,))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (row["from_user"], "friend_accepted", "%s принял вашу заявку в друзья" % user["nick"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/friends/decline")
@require_auth
def decline_request(user):
    data = request.json or {}
    req_id = data.get("request_id")
    conn = get_connection()
    row = conn.execute("SELECT to_user FROM friend_requests WHERE id=?", (req_id,)).fetchone()
    if not row or row["to_user"] != user["id"]:
        conn.close()
        return jsonify({"error": "Заявка не найдена"}), 404
    conn.execute("DELETE FROM friend_requests WHERE id=?", (req_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/friends/remove")
@require_auth
def remove_friend(user):
    data = request.json or {}
    fid = data.get("user_id")
    conn = get_connection()
    conn.execute(
        "DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
        (user["id"], fid, fid, user["id"]),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True})


# ==================== ЛИЧНЫЕ СООБЩЕНИЯ ====================

def _are_friends(conn, a, b):
    return conn.execute(
        "SELECT 1 FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
        (a, b, b, a),
    ).fetchone()


@app.post("/messages")
@require_auth
def send_message(user):
    data = request.json or {}
    to_id = data.get("to")
    content = (data.get("content") or "").strip()
    if not to_id or not content:
        return jsonify({"error": "Нет получателя или текста"}), 400
    if len(content) > 2000:
        return jsonify({"error": "Сообщение слишком длинное (максимум 2000)"}), 400
    conn = get_connection()
    recv = conn.execute("SELECT only_friends_can_dm FROM users WHERE id=?", (to_id,)).fetchone()
    if not recv:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if recv["only_friends_can_dm"] and not _are_friends(conn, user["id"], to_id):
        conn.close()
        return jsonify({"error": "Этот пользователь принимает сообщения только от друзей"}), 403
    cur = conn.execute(
        "INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)",
        (user["id"], to_id, encrypt_text(content)),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": cur.lastrowid}), 201


def _reactions_for(conn, ids, uid):
    if not ids:
        return {}
    marks = ",".join("?" for _ in ids)
    rows = conn.execute(
        "SELECT message_id, emoji, COUNT(*) AS c, MAX(user_id=?) AS mine "
        "FROM reactions WHERE message_id IN (%s) GROUP BY message_id, emoji" % marks,
        [uid] + ids,
    ).fetchall()
    out = {}
    for r in rows:
        out.setdefault(r["message_id"], []).append({"emoji": r["emoji"], "count": r["c"], "mine": bool(r["mine"])})
    return out


@app.get("/messages/<int:fid>")
@require_auth
def get_chat(user, fid):
    uid = user["id"]
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, sender_id, content, sent_at, edited, deleted FROM messages "
        "WHERE chat_id IS NULL AND ((sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)) "
        "ORDER BY id", (uid, fid, fid, uid),
    ).fetchall()
    hidden = {r["message_id"] for r in conn.execute(
        "SELECT message_id FROM message_hidden WHERE user_id=?", (uid,)).fetchall()}
    nicks = {r["id"]: r["nick"] for r in conn.execute("SELECT id, nick FROM users").fetchall()}
    conn.execute("UPDATE messages SET read=1 WHERE sender_id=? AND receiver_id=? AND chat_id IS NULL",
                 (fid, uid))
    conn.commit()
    conn.close()
    visible = [r for r in rows if r["id"] not in hidden]
    reacts = _reactions_for(conn, [r["id"] for r in visible], uid) if visible else {}
    return jsonify({"messages": [{
        "id": r["id"],
        "sender_id": r["sender_id"],
        "sender_nick": nicks.get(r["sender_id"], "?"),
        "content": None if r["deleted"] else decrypt_text(r["content"]),
        "sent_at": r["sent_at"],
        "edited": r["edited"],
        "deleted": r["deleted"],
        "mine": r["sender_id"] == uid,
        "reactions": reacts.get(r["id"], []),
    } for r in visible]})


@app.get("/chats")
@require_auth
def chat_list(user):
    uid = user["id"]
    conn = get_connection()
    rows = conn.execute(
        "SELECT u.id, u.nick, u.last_seen, u.hide_status, "
        "(SELECT content FROM messages m WHERE ((m.sender_id=? AND m.receiver_id=u.id) "
        "  OR (m.sender_id=u.id AND m.receiver_id=?)) AND m.deleted=0 ORDER BY m.id DESC LIMIT 1) AS last_content, "
        "(SELECT sent_at FROM messages m WHERE ((m.sender_id=? AND m.receiver_id=u.id) "
        "  OR (m.sender_id=u.id AND m.receiver_id=?)) ORDER BY m.id DESC LIMIT 1) AS last_at, "
        "(SELECT COUNT(*) FROM messages m WHERE m.sender_id=u.id AND m.receiver_id=? "
        "  AND m.read=0 AND m.deleted=0) AS unread "
        "FROM friends f JOIN users u ON (u.id=f.friend_id AND f.user_id=?) OR (u.id=f.user_id AND f.friend_id=?)",
        (uid, uid, uid, uid, uid, uid, uid),
    ).fetchall()
    conn.close()
    chats = []
    for r in rows:
        online = False
        if not r["hide_status"] and r["last_seen"]:
            try:
                t = datetime.strptime(r["last_seen"], "%Y-%m-%d %H:%M:%S")
                online = (datetime.now() - t).total_seconds() < 90
            except Exception:
                pass
        chats.append({
            "id": r["id"], "nick": r["nick"], "unread": r["unread"],
            "last_content": decrypt_text(r["last_content"]) if r["last_content"] else None,
            "last_at": r["last_at"], "online": online,
        })
    return jsonify({"chats": chats})


# ==================== ДЕЙСТВИЯ С СООБЩЕНИЯМИ ====================

def _message_access(conn, user, mid):
    row = conn.execute(
        "SELECT sender_id, receiver_id, chat_id FROM messages WHERE id=?", (mid,)
    ).fetchone()
    if not row:
        return None
    if row["sender_id"] == user["id"] or row["receiver_id"] == user["id"]:
        return row
    if row["chat_id"] and get_role(conn, row["chat_id"], user["id"]):
        return row
    return None


@app.post("/messages/<int:mid>/edit")
@require_auth
def edit_message(user, mid):
    data = request.json or {}
    content = (data.get("content") or "").strip()
    if not content or len(content) > 2000:
        return jsonify({"error": "Текст: 1-2000 символов"}), 400
    conn = get_connection()
    row = conn.execute("SELECT sender_id, deleted FROM messages WHERE id=?", (mid,)).fetchone()
    if not row or row["deleted"]:
        conn.close()
        return jsonify({"error": "Сообщение не найдено"}), 404
    if row["sender_id"] != user["id"]:
        conn.close()
        return jsonify({"error": "Редактировать можно только свои сообщения"}), 403
    conn.execute("UPDATE messages SET content=?, edited=1 WHERE id=?", (encrypt_text(content), mid))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/messages/<int:mid>/hide")
@require_auth
def hide_message(user, mid):
    conn = get_connection()
    if not _message_access(conn, user, mid):
        conn.close()
        return jsonify({"error": "Сообщение не найдено"}), 404
    conn.execute("INSERT OR IGNORE INTO message_hidden (message_id, user_id) VALUES (?, ?)", (mid, user["id"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/messages/<int:mid>/delete_all")
@require_auth
def delete_for_all(user, mid):
    conn = get_connection()
    row = conn.execute("SELECT sender_id FROM messages WHERE id=?", (mid,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Сообщение не найдено"}), 404
    if row["sender_id"] != user["id"]:
        conn.close()
        return jsonify({"error": "Удалить у всех может только автор"}), 403
    conn.execute("UPDATE messages SET deleted=1 WHERE id=?", (mid,))
    conn.execute("DELETE FROM reactions WHERE message_id=?", (mid,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/messages/<int:mid>/reaction")
@require_auth
def toggle_reaction(user, mid):
    data = request.json or {}
    emoji = data.get("emoji") or ""
    if emoji not in ["👍", "❤️", "🔥", "😂", "😮", "😢"]:
        return jsonify({"error": "Неизвестная реакция"}), 400
    conn = get_connection()
    row = conn.execute("SELECT sender_id, receiver_id, chat_id, deleted FROM messages WHERE id=?", (mid,)).fetchone()
    if not row or row["deleted"]:
        conn.close()
        return jsonify({"error": "Сообщение не найдено"}), 404
    if not _message_access(conn, user, mid):
        conn.close()
        return jsonify({"error": "Нет доступа к сообщению"}), 403
    existing = conn.execute(
        "SELECT id FROM reactions WHERE message_id=? AND user_id=? AND emoji=?",
        (mid, user["id"], emoji),
    ).fetchone()
    if existing:
        conn.execute("DELETE FROM reactions WHERE id=?", (existing["id"],))
        toggled = False
    else:
        conn.execute("INSERT INTO reactions (message_id, user_id, emoji) VALUES (?, ?, ?)",
                     (mid, user["id"], emoji))
        toggled = True
    conn.commit()
    conn.close()
    return jsonify({"success": True, "toggled": toggled})


# ==================== ГРУППОВЫЕ ЧАТЫ ====================

def get_role(conn, gid, uid):
    row = conn.execute(
        "SELECT role FROM chat_members WHERE chat_id=? AND user_id=?", (gid, uid)
    ).fetchone()
    return row["role"] if row else None


def group_system(conn, gid, text):
    conn.execute("INSERT INTO messages (sender_id, chat_id, content) VALUES (NULL, ?, ?)",
                 (gid, encrypt_text(text)))


@app.post("/groups")
@require_auth
def create_group(user):
    data = request.json or {}
    name = (data.get("name") or "").strip()
    if not (2 <= len(name) <= 40):
        return jsonify({"error": "Название группы: 2-40 символов"}), 400
    conn = get_connection()
    code = gen_invite_code()
    while conn.execute("SELECT 1 FROM chats WHERE invite_code=?", (code,)).fetchone():
        code = gen_invite_code()
    cur = conn.execute("INSERT INTO chats (name, owner_id, invite_code) VALUES (?, ?, ?)",
                       (name, user["id"], code))
    gid = cur.lastrowid
    conn.execute("INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, 'owner')",
                 (gid, user["id"]))
    group_system(conn, gid, "%s создал группу «%s». Код приглашения: %s" % (user["nick"], name, code))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": gid, "invite_code": code}), 201


@app.get("/groups")
@require_auth
def list_groups(user):
    uid = user["id"]
    conn = get_connection()
    rows = conn.execute(
        "SELECT c.id, c.name, c.owner_id, cm.role, "
        "(SELECT COUNT(*) FROM messages m WHERE m.chat_id=c.id AND m.id > cm.last_read_id "
        "  AND (m.sender_id IS NULL OR m.sender_id != ?) AND m.deleted=0) AS unread, "
        "(SELECT m.content FROM messages m WHERE m.chat_id=c.id AND m.deleted=0 ORDER BY m.id DESC LIMIT 1) AS last_content, "
        "(SELECT u.nick FROM messages m JOIN users u ON u.id=m.sender_id "
        "  WHERE m.chat_id=c.id AND m.deleted=0 AND m.sender_id IS NOT NULL ORDER BY m.id DESC LIMIT 1) AS last_nick, "
        "(SELECT m.sent_at FROM messages m WHERE m.chat_id=c.id AND m.deleted=0 ORDER BY m.id DESC LIMIT 1) AS last_at "
        "FROM chats c JOIN chat_members cm ON cm.chat_id=c.id AND cm.user_id=?",
        (uid, uid),
    ).fetchall()
    conn.close()
    out = []
    for r in rows:
        content = r["last_content"]
        out.append({
            "id": r["id"], "name": r["name"], "role": r["role"], "unread": r["unread"],
            "last_content": decrypt_text(content) if content else None,
            "last_nick": r["last_nick"], "last_at": r["last_at"],
        })
    return jsonify({"groups": out})


@app.get("/groups/<int:gid>")
@require_auth
def group_info(user, gid):
    conn = get_connection()
    role = get_role(conn, gid, user["id"])
    if not role:
        conn.close()
        return jsonify({"error": "Вы не участник этой группы"}), 403
    chat = conn.execute("SELECT name, owner_id, invite_code FROM chats WHERE id=?", (gid,)).fetchone()
    members = conn.execute(
        "SELECT u.id, u.nick, u.last_seen, u.hide_status, cm.role, cm.joined_at "
        "FROM chat_members cm JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=? "
        "ORDER BY CASE cm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, cm.joined_at",
        (gid,),
    ).fetchall()
    conn.close()
    now = datetime.now()
    out_members = []
    for r in members:
        online = False
        if not r["hide_status"] and r["last_seen"]:
            try:
                online = (now - datetime.strptime(r["last_seen"], "%Y-%m-%d %H:%M:%S")).total_seconds() < 90
            except Exception:
                pass
        out_members.append({"id": r["id"], "nick": r["nick"], "role": r["role"], "online": online})
    info = {
        "id": gid, "name": chat["name"], "owner_id": chat["owner_id"], "my_role": role,
        "members": out_members,
    }
    if role in ("owner", "admin"):
        info["invite_code"] = chat["invite_code"]
    return jsonify(info)


@app.post("/groups/join")
@require_auth
def join_group(user):
    data = request.json or {}
    code = (data.get("code") or "").strip().upper()
    if not code:
        return jsonify({"error": "Введите код приглашения"}), 400
    conn = get_connection()
    chat = conn.execute("SELECT id, name FROM chats WHERE UPPER(invite_code)=?", (code,)).fetchone()
    if not chat:
        conn.close()
        return jsonify({"error": "Код не найден"}), 404
    if get_role(conn, chat["id"], user["id"]):
        conn.close()
        return jsonify({"error": "Вы уже участник этой группы"}), 409
    count = conn.execute("SELECT COUNT(*) AS c FROM chat_members WHERE chat_id=?", (chat["id"],)).fetchone()["c"]
    if count >= 50:
        conn.close()
        return jsonify({"error": "В группе максимум 50 участников"}), 400
    conn.execute("INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, 'member')",
                 (chat["id"], user["id"]))
    group_system(conn, chat["id"], "%s присоединился по коду приглашения" % user["nick"])
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": chat["id"], "name": chat["name"]})


@app.put("/groups/<int:gid>")
@require_auth
def rename_group(user, gid):
    data = request.json or {}
    name = (data.get("name") or "").strip()
    if not (2 <= len(name) <= 40):
        return jsonify({"error": "Название группы: 2-40 символов"}), 400
    conn = get_connection()
    if get_role(conn, gid, user["id"]) != "owner":
        conn.close()
        return jsonify({"error": "Переименовать может только владелец"}), 403
    conn.execute("UPDATE chats SET name=? WHERE id=?", (name, gid))
    group_system(conn, gid, "%s переименовал группу в «%s»" % (user["nick"], name))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.delete("/groups/<int:gid>")
@require_auth
def delete_group(user, gid):
    conn = get_connection()
    if get_role(conn, gid, user["id"]) != "owner":
        conn.close()
        return jsonify({"error": "Удалить группу может только владелец"}), 403
    ids = [r["id"] for r in conn.execute("SELECT id FROM messages WHERE chat_id=?", (gid,)).fetchall()]
    if ids:
        marks = ",".join("?" for _ in ids)
        conn.execute("DELETE FROM reactions WHERE message_id IN (%s)" % marks, ids)
        conn.execute("DELETE FROM message_hidden WHERE message_id IN (%s)" % marks, ids)
    conn.execute("DELETE FROM messages WHERE chat_id=?", (gid,))
    conn.execute("DELETE FROM chat_members WHERE chat_id=?", (gid,))
    conn.execute("DELETE FROM chats WHERE id=?", (gid,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/groups/<int:gid>/members")
@require_auth
def add_member(user, gid):
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    conn = get_connection()
    role = get_role(conn, gid, user["id"])
    if role not in ("owner", "admin"):
        conn.close()
        return jsonify({"error": "Добавлять участников могут владелец и админы"}), 403
    target = conn.execute("SELECT id, nick FROM users WHERE nick=?", (nick,)).fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if get_role(conn, gid, target["id"]):
        conn.close()
        return jsonify({"error": "Этот пользователь уже в группе"}), 409
    count = conn.execute("SELECT COUNT(*) AS c FROM chat_members WHERE chat_id=?", (gid,)).fetchone()["c"]
    if count >= 50:
        conn.close()
        return jsonify({"error": "В группе максимум 50 участников"}), 400
    conn.execute("INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, 'member')",
                 (gid, target["id"]))
    group_system(conn, gid, "%s добавил %s в группу" % (user["nick"], target["nick"]))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (target["id"], "group_added", "%s добавил вас в группу" % user["nick"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.delete("/groups/<int:gid>/members/<int:uid>")
@require_auth
def kick_member(user, gid, uid):
    conn = get_connection()
    my_role = get_role(conn, gid, user["id"])
    if uid == user["id"]:
        conn.close()
        return jsonify({"error": "Используйте «Покинуть группу»"}), 400
    target_role = get_role(conn, gid, uid)
    if not target_role:
        conn.close()
        return jsonify({"error": "Участник не найден"}), 404
    allowed = my_role == "owner" or (my_role == "admin" and target_role == "member")
    if not allowed:
        conn.close()
        return jsonify({"error": "Недостаточно прав для исключения"}), 403
    conn.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (gid, uid))
    group_system(conn, gid, "%s исключил %s из группы" % (user["nick"], _nick_by_id(conn, uid)))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (uid, "group_kicked", "%s исключил вас из группы" % user["nick"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


def _nick_by_id(conn, uid):
    row = conn.execute("SELECT nick FROM users WHERE id=?", (uid,)).fetchone()
    return row["nick"] if row else "?"


@app.put("/groups/<int:gid>/members/<int:uid>")
@require_auth
def set_member_role(user, gid, uid):
    data = request.json or {}
    role = data.get("role")
    if role not in ("admin", "member"):
        return jsonify({"error": "Роль должна быть admin или member"}), 400
    conn = get_connection()
    chat = conn.execute("SELECT owner_id FROM chats WHERE id=?", (gid,)).fetchone()
    if not chat:
        conn.close()
        return jsonify({"error": "Группа не найдена"}), 404
    if get_role(conn, gid, user["id"]) != "owner":
        conn.close()
        return jsonify({"error": "Роли меняет только владелец"}), 403
    if uid == chat["owner_id"]:
        conn.close()
        return jsonify({"error": "Нельзя менять роль владельца"}), 400
    target_role = get_role(conn, gid, uid)
    if target_role not in ("admin", "member"):
        conn.close()
        return jsonify({"error": "Участник не найден"}), 404
    conn.execute("UPDATE chat_members SET role=? WHERE chat_id=? AND user_id=?", (role, gid, uid))
    nick = _nick_by_id(conn, uid)
    if role == "admin":
        group_system(conn, gid, "%s назначил %s админом группы" % (user["nick"], nick))
    else:
        group_system(conn, gid, "%s снял права админа с %s" % (user["nick"], nick))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.post("/groups/<int:gid>/leave")
@require_auth
def leave_group(user, gid):
    conn = get_connection()
    role = get_role(conn, gid, user["id"])
    if not role:
        conn.close()
        return jsonify({"error": "Вы не участник этой группы"}), 404
    conn.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (gid, user["id"]))
    group_system(conn, gid, "%s покинул группу" % user["nick"])
    chat = conn.execute("SELECT owner_id, name FROM chats WHERE id=?", (gid,)).fetchone()
    if role == "owner":
        successor = conn.execute(
            "SELECT user_id FROM chat_members WHERE chat_id=? "
            "ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, joined_at LIMIT 1", (gid,)
        ).fetchone()
        if successor:
            conn.execute("UPDATE chats SET owner_id=? WHERE id=?", (successor["user_id"], gid))
            nick = _nick_by_id(conn, successor["user_id"])
            group_system(conn, gid, "%s теперь владелец группы" % nick)
            conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                         (successor["user_id"], "group_owner", "Вы теперь владелец группы «%s»" % chat["name"]))
        else:
            ids = [r["id"] for r in conn.execute("SELECT id FROM messages WHERE chat_id=?", (gid,)).fetchall()]
            if ids:
                marks = ",".join("?" for _ in ids)
                conn.execute("DELETE FROM reactions WHERE message_id IN (%s)" % marks, ids)
                conn.execute("DELETE FROM message_hidden WHERE message_id IN (%s)" % marks, ids)
            conn.execute("DELETE FROM messages WHERE chat_id=?", (gid,))
            conn.execute("DELETE FROM chats WHERE id=?", (gid,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.get("/groups/<int:gid>/messages")
@require_auth
def group_messages(user, gid):
    uid = user["id"]
    conn = get_connection()
    if not get_role(conn, gid, uid):
        conn.close()
        return jsonify({"error": "Вы не участник этой группы"}), 403
    rows = conn.execute(
        "SELECT id, sender_id, content, sent_at, edited, deleted FROM messages "
        "WHERE chat_id=? ORDER BY id", (gid,),
    ).fetchall()
    hidden = {r["message_id"] for r in conn.execute(
        "SELECT message_id FROM message_hidden WHERE user_id=?", (uid,)).fetchall()}
    nicks = {r["id"]: r["nick"] for r in conn.execute("SELECT id, nick FROM users").fetchall()}
    visible = [r for r in rows if r["id"] not in hidden]
    reacts = _reactions_for(conn, [r["id"] for r in visible], uid) if visible else {}
    max_id = max((r["id"] for r in rows), default=0)
    conn.execute("UPDATE chat_members SET last_read_id=? WHERE chat_id=? AND user_id=?",
                 (max_id, gid, uid))
    conn.commit()
    conn.close()
    return jsonify({"messages": [{
        "id": r["id"],
        "sender_id": r["sender_id"],
        "sender_nick": nicks.get(r["sender_id"]) if r["sender_id"] else None,
        "content": None if r["deleted"] else decrypt_text(r["content"]),
        "sent_at": r["sent_at"],
        "edited": r["edited"],
        "deleted": r["deleted"],
        "mine": r["sender_id"] == uid,
        "reactions": reacts.get(r["id"], []),
    } for r in visible]})


@app.post("/groups/<int:gid>/messages")
@require_auth
def send_group_message(user, gid):
    data = request.json or {}
    content = (data.get("content") or "").strip()
    if not content:
        return jsonify({"error": "Пустое сообщение"}), 400
    if len(content) > 2000:
        return jsonify({"error": "Сообщение слишком длинное (максимум 2000)"}), 400
    conn = get_connection()
    if not get_role(conn, gid, user["id"]):
        conn.close()
        return jsonify({"error": "Вы не участник этой группы"}), 403
    cur = conn.execute("INSERT INTO messages (sender_id, chat_id, content) VALUES (?, ?, ?)",
                       (user["id"], gid, encrypt_text(content)))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": cur.lastrowid}), 201


# ==================== СТАТИСТИКА И СОБЫТИЯ ====================

@app.get("/stats")
@require_auth
def stats(user):
    conn = get_connection()
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    my_friends = len(_friends(conn, user["id"]))
    my_groups = conn.execute(
        "SELECT COUNT(*) FROM chat_members WHERE user_id=?", (user["id"],)
    ).fetchone()[0]
    unread_private = conn.execute(
        "SELECT COUNT(*) FROM messages WHERE receiver_id=? AND read=0 AND deleted=0 AND chat_id IS NULL",
        (user["id"],),
    ).fetchone()[0]
    unread_groups = conn.execute(
        "SELECT COALESCE(SUM(sub.c),0) FROM ("
        "SELECT (SELECT COUNT(*) FROM messages m WHERE m.chat_id=c.id AND m.id > cm.last_read_id "
        "AND (m.sender_id IS NULL OR m.sender_id != ?) AND m.deleted=0) AS c "
        "FROM chats c JOIN chat_members cm ON cm.chat_id=c.id AND cm.user_id=?)",
        (user["id"], user["id"]),
    ).fetchone()[0]
    conn.close()
    return jsonify({
        "total_users": total_users, "total_friends": my_friends,
        "total_groups": my_groups,
        "unread": unread_private + unread_groups, "status": "online",
    })


@app.get("/events")
@require_auth
def events(user):
    conn = get_connection()
    rows = conn.execute(
        "SELECT type, message, created_at FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 15",
        (user["id"],),
    ).fetchall()
    conn.close()
    return jsonify({"events": [{"type": r["type"], "message": r["message"],
                                "created_at": r["created_at"]} for r in rows]})


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
