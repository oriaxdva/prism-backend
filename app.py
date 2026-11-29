import os
import json
import time
import random
import string
import sqlite3

from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
import bcrypt
from cryptography.fernet import Fernet

from database import init_db, get_conn

init_db()

app = Flask(__name__)
CORS(app, supports_credentials=True,
     origins=["http://127.0.0.1:5500", "http://localhost:5500"])

KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret.key")


def load_key():
    if not os.path.exists(KEY_PATH):
        with open(KEY_PATH, "wb") as f:
            f.write(Fernet.generate_key())
    with open(KEY_PATH, "rb") as f:
        return f.read()


fernet = Fernet(load_key())


def enc(text):
    return fernet.encrypt(text.encode()).decode()


def dec(text):
    try:
        return fernet.decrypt(text.encode()).decode()
    except Exception:
        return ""


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def hash_pw(p):
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()


def check_pw(p, h):
    return bcrypt.checkpw(p.encode(), h.encode())


sessions = {}
last_seen = {}
rate_map = {}


def rate_ok(key, limit=10):
    t = time.time()
    lst = [x for x in rate_map.get(key, []) if t - x < 60]
    if len(lst) >= limit:
        return False
    lst.append(t)
    rate_map[key] = lst
    return True


def client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "?")


def make_session(uid):
    token = "".join(random.choices(string.ascii_letters + string.digits, k=48))
    sessions[token] = uid
    return token


def current_user():
    token = request.cookies.get("session")
    uid = sessions.get(token)
    if not uid:
        return None
    conn = get_conn()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return u


def need_auth():
    u = current_user()
    if not u:
        return None, (jsonify({"error": "Требуется вход"}), 401)
    last_seen[u["id"]] = time.time()
    return u, None


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def bad(msg, code=400):
    return jsonify({"error": msg}), code


# ---------- Вход и регистрация ----------

@app.post("/register")
def register():
    if not rate_ok("reg:" + client_ip(), 10):
        return bad("Слишком много попыток, подожди минуту", 429)
    d = request.get_json(silent=True) or {}
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    if not (2 <= len(username) <= 24):
        return bad("Ник: от 2 до 24 символов")
    if len(password) < 6:
        return bad("Пароль: минимум 6 символов")
    conn = get_conn()
    if conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
        conn.close()
        return bad("Такой ник уже занят")
    cur = conn.execute(
        "INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)",
        (username, hash_pw(password), now()))
    uid = cur.lastrowid
    conn.commit()
    conn.close()
    token = make_session(uid)
    resp = jsonify({"ok": True, "username": username})
    resp.set_cookie("session", token, httponly=True, samesite="Lax", max_age=7 * 24 * 3600)
    return resp


@app.post("/login")
def login():
    if not rate_ok("login:" + client_ip(), 10):
        return bad("Слишком много попыток, подожди минуту", 429)
    d = request.get_json(silent=True) or {}
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    conn = get_conn()
    u = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not u or not check_pw(password, u["password_hash"]):
        if u and u["recovery_code_hash"]:
            return jsonify({"error": "Неверный пароль", "has_recovery": True,
                            "message": "У этого аккаунта задан секретный код — можно войти по нему"}), 401
        return bad("Неверный ник или пароль", 401)
    token = make_session(u["id"])
    resp = jsonify({"ok": True, "username": u["username"], "theme": u["theme"]})
    resp.set_cookie("session", token, httponly=True, samesite="Lax", max_age=7 * 24 * 3600)
    return resp


@app.post("/recover")
def recover():
    if not rate_ok("rec:" + client_ip(), 5):
        return bad("Слишком много попыток восстановления, подожди минуту", 429)
    d = request.get_json(silent=True) or {}
    username = (d.get("username") or "").strip()
    code = d.get("code") or ""
    conn = get_conn()
    u = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not u or not u["recovery_code_hash"] or not check_pw(code, u["recovery_code_hash"]):
        return bad("Неверный секретный код", 401)
    token = make_session(u["id"])
    resp = jsonify({"ok": True, "username": u["username"], "theme": u["theme"]})
    resp.set_cookie("session", token, httponly=True, samesite="Lax", max_age=7 * 24 * 3600)
    return resp


@app.post("/logout")
def logout():
    token = request.cookies.get("session")
    sessions.pop(token, None)
    resp = jsonify({"ok": True})
    resp.delete_cookie("session")
    return resp


@app.get("/me")
def me():
    u, err = need_auth()
    if err:
        return err
    return jsonify({"id": u["id"], "username": u["username"], "status": u["status"],
                    "theme": u["theme"],
                    "privacy_messages_only_friends": bool(u["privacy_messages_only_friends"]),
                    "group_add_mode": u["group_add_mode"],
                    "has_recovery": bool(u["recovery_code_hash"])})


# ---------- Профиль ----------

@app.put("/profile")
def update_profile():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    conn = get_conn()
    if "username" in d:
        username = (d["username"] or "").strip()
        if not (2 <= len(username) <= 24):
            conn.close()
            return bad("Ник: от 2 до 24 символов")
        row = conn.execute("SELECT id FROM users WHERE username=? AND id<>?",
                           (username, u["id"])).fetchone()
        if row:
            conn.close()
            return bad("Такой ник уже занят")
        conn.execute("UPDATE users SET username=? WHERE id=?", (username, u["id"]))
    if "status" in d:
        status = (d["status"] or "").strip()[:100]
        conn.execute("UPDATE users SET status=? WHERE id=?", (status, u["id"]))
    if "theme" in d:
        conn.execute("UPDATE users SET theme=? WHERE id=?", (d["theme"], u["id"]))
    if "privacy_messages_only_friends" in d:
        conn.execute("UPDATE users SET privacy_messages_only_friends=? WHERE id=?",
                     (1 if d["privacy_messages_only_friends"] else 0, u["id"]))
    if "group_add_mode" in d:
        mode = d["group_add_mode"]
        if mode not in ("nobody", "friends"):
            conn.close()
            return bad("Неверный режим приватности групп")
        conn.execute("UPDATE users SET group_add_mode=? WHERE id=?", (mode, u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/profile/password")
def change_password():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    old, new = d.get("old") or "", d.get("new") or ""
    if not check_pw(old, u["password_hash"]):
        return bad("Старый пароль неверен", 403)
    if len(new) < 6:
        return bad("Новый пароль: минимум 6 символов")
    conn = get_conn()
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(new), u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/profile/recovery")
def set_recovery():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    code = (d.get("code") or "").strip()
    password = d.get("password") or ""
    if not check_pw(password, u["password_hash"]):
        return bad("Неверный пароль — подтверди, что это ты", 403)
    if len(code) < 10:
        return bad("Секретный код: минимум 10 символов")
    conn = get_conn()
    conn.execute("UPDATE users SET recovery_code_hash=? WHERE id=?", (hash_pw(code), u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------- Поиск людей и друзья ----------

@app.get("/users/search")
def search_users():
    u, err = need_auth()
    if err:
        return err
    q = (request.args.get("q") or "").strip().lower()
    if len(q) < 1:
        return jsonify({"users": []})
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, username, status FROM users WHERE lower(username) LIKE ? AND id<>? LIMIT 10",
        ("%" + q + "%", u["id"])).fetchall()
    conn.close()
    return jsonify({"users": [dict(r) for r in rows]})


def is_friend(a, b):
    conn = get_conn()
    row = conn.execute(
        "SELECT id FROM friendships WHERE (user_a=? AND user_b=?) OR (user_a=? AND user_b=?)",
        (min(a, b), max(a, b), min(a, b), max(a, b))).fetchone()
    conn.close()
    return bool(row)


@app.post("/friends/request")
def friend_request():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    nick = (d.get("username") or "").strip()
    conn = get_conn()
    target = conn.execute("SELECT id FROM users WHERE username=?", (nick,)).fetchone()
    if not target:
        conn.close()
        return bad("Пользователь не найден")
    tid = target["id"]
    if tid == u["id"]:
        conn.close()
        return bad("Это ты сам")
    if is_friend(u["id"], tid):
        conn.close()
        return bad("Вы уже друзья")
    ex = conn.execute("SELECT id FROM friend_requests WHERE from_id=? AND to_id=?",
                      (u["id"], tid)).fetchone()
    if ex:
        conn.close()
        return bad("Заявка уже отправлена")
    conn.execute("INSERT INTO friend_requests(from_id, to_id, created_at) VALUES(?,?,?)",
                 (u["id"], tid, now()))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.get("/friends/requests")
def friend_requests_list():
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    rows = conn.execute(
        "SELECT r.id, r.from_id, us.username FROM friend_requests r "
        "JOIN users us ON us.id=r.from_id WHERE r.to_id=?", (u["id"],)).fetchall()
    conn.close()
    return jsonify({"requests": [dict(r) for r in rows]})


@app.post("/friends/respond")
def friend_respond():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    rid, accept = d.get("request_id"), bool(d.get("accept"))
    conn = get_conn()
    r = conn.execute("SELECT * FROM friend_requests WHERE id=? AND to_id=?", (rid, u["id"])).fetchone()
    if not r:
        conn.close()
        return bad("Заявка не найдена")
    if accept:
        a, b = min(u["id"], r["from_id"]), max(u["id"], r["from_id"])
        conn.execute("INSERT INTO friendships(user_a, user_b, created_at) VALUES(?,?,?)",
                     (a, b, now()))
    conn.execute("DELETE FROM friend_requests WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.get("/friends")
def friends_list():
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    rows = conn.execute(
        "SELECT us.id, us.username, us.status, us.group_add_mode FROM friendships f "
        "JOIN users us ON us.id = CASE WHEN f.user_a=? THEN f.user_b ELSE f.user_a END "
        "WHERE f.user_a=? OR f.user_b=?", (u["id"], u["id"], u["id"])).fetchall()
    conn.close()
    online_threshold = time.time() - 70
    out = [{"id": r["id"], "username": r["username"], "status": r["status"],
            "group_add_mode": r["group_add_mode"],
            "online": last_seen.get(r["id"], 0) > online_threshold} for r in rows]
    return jsonify({"friends": out})


@app.delete("/friends/<int:fid>")
def friend_remove(fid):
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    conn.execute("DELETE FROM friendships WHERE (user_a=? AND user_b=?) OR (user_a=? AND user_b=?)",
                 (min(u["id"], fid), max(u["id"], fid), min(u["id"], fid), max(u["id"], fid)))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------- Чаты и сообщения ----------

def ensure_dm(a, b):
    conn = get_conn()
    row = conn.execute(
        "SELECT c.id FROM chats c "
        "JOIN chat_members m1 ON m1.chat_id=c.id AND m1.user_id=? "
        "JOIN chat_members m2 ON m2.chat_id=c.id AND m2.user_id=? "
        "WHERE c.is_group=0", (a, b)).fetchone()
    if row:
        conn.close()
        return row["id"]
    cur = conn.execute("INSERT INTO chats(is_group, created_by, created_at) VALUES(0,?,?)",
                       (a, now()))
    cid = cur.lastrowid
    for uid in (a, b):
        conn.execute("INSERT INTO chat_members(chat_id, user_id, role, joined_at) VALUES(?,?,'member',?)",
                     (cid, uid, now()))
    conn.commit()
    conn.close()
    return cid


def member_row(cid, uid):
    conn = get_conn()
    r = conn.execute("SELECT * FROM chat_members WHERE chat_id=? AND user_id=?", (cid, uid)).fetchone()
    conn.close()
    return r


def get_chat(cid):
    conn = get_conn()
    c = conn.execute("SELECT * FROM chats WHERE id=?", (cid,)).fetchone()
    conn.close()
    return c


def get_perms(chat):
    try:
        return json.loads(chat["admin_permissions"] or "{}")
    except Exception:
        return {}


DEFAULT_PERMS = {"add_members": True, "kick": True, "delete_msgs": False,
                 "invite_code": True, "rename": False}


def can(chat, member, perm):
    if member["role"] == "owner":
        return True
    if member["role"] == "admin":
        return bool(get_perms(chat).get(perm, DEFAULT_PERMS.get(perm)))
    return False


def sys_msg(cid, text):
    conn = get_conn()
    conn.execute("INSERT INTO messages(chat_id, sender_id, content, content_type, created_at) "
                 "VALUES(?,NULL,?,'system',?)", (cid, enc(text), now()))
    conn.commit()
    conn.close()


def nick_of(uid):
    conn = get_conn()
    r = conn.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return r["username"] if r else "?"


@app.get("/chats")
def chats_list():
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    rows = conn.execute(
        "SELECT c.*, m.last_read_id FROM chats c JOIN chat_members m ON m.chat_id=c.id "
        "WHERE m.user_id=?", (u["id"],)).fetchall()
    out = []
    for c in rows:
        peer = None
        if not c["is_group"]:
            pr = conn.execute(
                "SELECT us.id, us.username, us.status FROM chat_members m "
                "JOIN users us ON us.id=m.user_id WHERE m.chat_id=? AND m.user_id<>?",
                (c["id"], u["id"])).fetchone()
            peer = dict(pr) if pr else None
        last = conn.execute(
            "SELECT id, sender_id, content, content_type, created_at FROM messages "
            "WHERE chat_id=? AND content_type IN ('text','system') ORDER BY id DESC LIMIT 1",
            (c["id"],)).fetchone()
        unread = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE chat_id=? AND content_type='text' "
            "AND sender_id<>? AND id>?", (c["id"], u["id"], c["last_read_id"] or 0)).fetchone()[0]
        members_cnt = conn.execute("SELECT COUNT(*) FROM chat_members WHERE chat_id=?",
                                   (c["id"],)).fetchone()[0]
        out.append({
            "id": c["id"], "is_group": bool(c["is_group"]),
            "name": c["name"] if c["is_group"] else (peer["username"] if peer else "?"),
            "peer": peer, "peer_online": bool(peer and last_seen.get(peer["id"], 0) > time.time() - 70),
            "last": ({"preview": dec(last["content"])[:60], "created_at": last["created_at"],
                      "mine": last["sender_id"] == u["id"]} if last else None),
            "unread": unread, "members_cnt": members_cnt,
        })
    conn.close()
    out.sort(key=lambda c: (c["last"] or {}).get("created_at", ""), reverse=True)
    return jsonify({"chats": out})


@app.get("/chats/<int:cid>/messages")
def chat_messages(cid):
    u, err = need_auth()
    if err:
        return err
    if not member_row(cid, u["id"]):
        return bad("Нет доступа к чату", 403)
    conn = get_conn()
    chat = conn.execute("SELECT * FROM chats WHERE id=?", (cid,)).fetchone()
    rows = conn.execute(
        "SELECT m.*, us.username AS sender_name FROM messages m "
        "LEFT JOIN users us ON us.id=m.sender_id WHERE m.chat_id=? "
        "AND m.id NOT IN (SELECT message_id FROM message_hidden WHERE user_id=?) "
        "ORDER BY m.id", (cid, u["id"])).fetchall()
    partner_read = 0
    if not chat["is_group"]:
        pr = conn.execute("SELECT last_read_id FROM chat_members WHERE chat_id=? AND user_id<>?",
                          (cid, u["id"])).fetchone()
        partner_read = pr["last_read_id"] if pr else 0
    reacts = {}
    for rr in conn.execute(
            "SELECT r.message_id, r.emoji, us.username FROM reactions r "
            "JOIN users us ON us.id=r.user_id WHERE r.message_id IN "
            "(SELECT id FROM messages WHERE chat_id=?)", (cid,)):
        reacts.setdefault(rr["message_id"], []).append({"emoji": rr["emoji"], "nick": rr["username"]})
    hidden = []
    if chat["is_group"]:
        me = member_row(cid, u["id"])
        hidden = [0 if me["role"] == "owner" else (1 if can(chat, me, "delete_msgs") else 0)]
    out = []
    for m in rows:
        if m["content_type"] == "system":
            out.append({"id": m["id"], "type": "system", "text": dec(m["content"]),
                        "created_at": m["created_at"]})
            continue
        if m["deleted"]:
            text = ""
        else:
            text = dec(m["content"])
        fwd = None
        if m["forwarded_from_id"]:
            fr = conn.execute(
                "SELECT m.id, us.username FROM messages m LEFT JOIN users us ON us.id=m.sender_id "
                "WHERE m.id=?", (m["forwarded_from_id"],)).fetchone()
            if fr:
                fwd = {"id": fr["id"], "from": fr["username"] or "неизвестный"}
        out.append({
            "id": m["id"], "type": "text", "text": text, "deleted": bool(m["deleted"]),
            "edited": bool(m["edited"]), "mine": m["sender_id"] == u["id"],
            "sender": m["sender_name"] or "?", "created_at": m["created_at"],
            "read": (partner_read >= m["id"]) if not chat["is_group"] else None,
            "reactions": reacts.get(m["id"], []), "forwarded": fwd,
        })
    conn.close()
    return jsonify({"messages": out, "can_delete_others": bool(hidden and hidden[0])})


@app.post("/chats/<int:cid>/read")
def chat_read(cid):
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    mx = conn.execute("SELECT MAX(id) FROM messages WHERE chat_id=?", (cid,)).fetchone()[0] or 0
    conn.execute("UPDATE chat_members SET last_read_id=? WHERE chat_id=? AND user_id=?",
                 (mx, cid, u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/chats/<int:cid>/messages")
def send_message(cid):
    u, err = need_auth()
    if err:
        return err
    if not member_row(cid, u["id"]):
        return bad("Нет доступа к чату", 403)
    d = request.get_json(silent=True) or {}
    text = (d.get("text") or "").strip()
    if not text or len(text) > 2000:
        return bad("Сообщение: от 1 до 2000 символов")
    chat = get_chat(cid)
    if not chat["is_group"]:
        pr = conn.execute(
            "SELECT us.* FROM chat_members m JOIN users us ON us.id=m.user_id "
            "WHERE m.chat_id=? AND m.user_id<>?", (cid, u["id"])).fetchone()
        if pr and pr["privacy_messages_only_friends"] and not is_friend(u["id"], pr["id"]):
            return bad("Этот пользователь принимает сообщения только от друзей", 403)
    conn = get_conn()
    cur = conn.execute("INSERT INTO messages(chat_id, sender_id, content, created_at) VALUES(?,?,?,?)",
                       (cid, u["id"], enc(text), now()))
    mid = cur.lastrowid
    conn.execute("UPDATE chat_members SET last_read_id=? WHERE chat_id=? AND user_id=?",
                 (mid, cid, u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": mid})


@app.put("/messages/<int:mid>")
def edit_message(mid):
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    m = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or m["sender_id"] != u["id"] or m["content_type"] != "text":
        conn.close()
        return bad("Редактировать можно только свои сообщения", 403)
    text = (request.get_json(silent=True) or {}).get("text", "").strip()
    if not text or len(text) > 2000:
        conn.close()
        return bad("Сообщение: от 1 до 2000 символов")
    conn.execute("UPDATE messages SET content=?, edited=1 WHERE id=?", (enc(text), mid))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.delete("/messages/<int:mid>")
def delete_message(mid):
    u, err = need_auth()
    if err:
        return err
    scope = (request.args.get("scope") or "self")
    conn = get_conn()
    m = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or m["content_type"] != "text":
        conn.close()
        return bad("Сообщение не найдено")
    if scope == "all":
        chat = conn.execute("SELECT * FROM chats WHERE id=?", (m["chat_id"],)).fetchone()
        me = member_row(m["chat_id"], u["id"])
        if not me:
            conn.close()
            return bad("Нет доступа", 403)
        if m["sender_id"] != u["id"] and not can(chat, me, "delete_msgs"):
            conn.close()
            return bad("Удалять чужие сообщения может только автор или админ с правом", 403)
        conn.execute("UPDATE messages SET deleted=1, content='' WHERE id=?", (mid,))
        conn.execute("DELETE FROM reactions WHERE message_id=?", (mid,))
    else:
        conn.execute("INSERT OR IGNORE INTO message_hidden(message_id, user_id) VALUES(?,?)",
                     (mid, u["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/messages/<int:mid>/react")
def react(mid):
    u, err = need_auth()
    if err:
        return err
    emoji = (request.get_json(silent=True) or {}).get("emoji", "")
    allowed = ["👍", "❤️", "🔥", "😂", "😮", "😢"]
    if emoji not in allowed:
        return bad("Такую реакцию нельзя поставить")
    conn = get_conn()
    m = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or m["content_type"] != "text":
        conn.close()
        return bad("Сообщение не найдено")
    if not member_row(m["chat_id"], u["id"]):
        conn.close()
        return bad("Нет доступа", 403)
    ex = conn.execute("SELECT id FROM reactions WHERE message_id=? AND user_id=? AND emoji=?",
                      (mid, u["id"], emoji)).fetchone()
    if ex:
        conn.execute("DELETE FROM reactions WHERE id=?", (ex["id"],))
    else:
        conn.execute("INSERT INTO reactions(message_id, user_id, emoji) VALUES(?,?,?)",
                     (mid, u["id"], emoji))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/messages/forward")
def forward():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    ids = d.get("message_ids") or []
    target = d.get("chat_id")
    if not ids or not target:
        return bad("Выбери сообщения и чат")
    if len(ids) > 10:
        return bad("За раз можно переслать до 10 сообщений")
    if not member_row(target, u["id"]):
        return bad("Нет доступа к чату-получателю", 403)
    chat = get_chat(target)
    conn = get_conn()
    inserted = []
    for mid in ids:
        m = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
        if not m:
            continue
        if m["content_type"] == "system":
            conn.close()
            return bad("Нельзя пересылать системные сообщения")
        if not member_row(m["chat_id"], u["id"]):
            conn.close()
            return bad("Нельзя пересылать сообщения из недоступных чатов", 403)
        if m["deleted"]:
            continue
        if not chat["is_group"]:
            pr = conn.execute(
                "SELECT us.* FROM chat_members cm JOIN users us ON us.id=cm.user_id "
                "WHERE cm.chat_id=? AND cm.user_id<>?", (target, u["id"])).fetchone()
            if pr and pr["privacy_messages_only_friends"] and not is_friend(u["id"], pr["id"]):
                conn.close()
                return bad("Получатель принимает сообщения только от друзей", 403)
        cur = conn.execute(
            "INSERT INTO messages(chat_id, sender_id, content, forwarded_from_id, created_at) "
            "VALUES(?,?,?,?,?)", (target, u["id"], m["content"], mid, now()))
        inserted.append(cur.lastrowid)
    conn.commit()
    conn.close()
    if not inserted:
        return bad("Нечего пересылать")
    return jsonify({"ok": True, "ids": inserted})


@app.post("/dm/<int:uid>")
def open_dm(uid):
    u, err = need_auth()
    if err:
        return err
    if not is_friend(u["id"], uid):
        peer = current_user()
        conn = get_conn()
        pr = conn.execute("SELECT privacy_messages_only_friends FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        if not pr:
            return bad("Пользователь не найден")
        if pr["privacy_messages_only_friends"]:
            return bad("Пользователь принимает сообщения только от друзей", 403)
    cid = ensure_dm(u["id"], uid)
    return jsonify({"ok": True, "chat_id": cid})


# ---------- Группы ----------

def gen_code():
    alphabet = string.ascii_uppercase + string.digits
    return "".join(random.choices(alphabet, k=8))


@app.post("/groups")
def create_group():
    u, err = need_auth()
    if err:
        return err
    d = request.get_json(silent=True) or {}
    name = (d.get("name") or "").strip()[:40]
    if len(name) < 2:
        return bad("Название группы: от 2 до 40 символов")
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO chats(is_group, name, invite_code, admin_title, admin_permissions, created_by, created_at) "
        "VALUES(1,?,?, 'Админ', ?, ?, ?)",
        (name, gen_code(), json.dumps(DEFAULT_PERMS), u["id"], now()))
    cid = cur.lastrowid
    conn.execute("INSERT INTO chat_members(chat_id, user_id, role, joined_at, last_read_id) "
                 "VALUES(?,?,'owner',?,0)", (cid, u["id"], now()))
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} создал группу «{name}»")
    return jsonify({"ok": True, "chat_id": cid, "invite_code": None})


@app.post("/groups/join")
def join_group():
    u, err = need_auth()
    if err:
        return err
    code = (request.get_json(silent=True) or {}).get("code", "").strip().upper()
    conn = get_conn()
    chat = conn.execute("SELECT * FROM chats WHERE invite_code=? AND is_group=1", (code,)).fetchone()
    if not chat:
        conn.close()
        return bad("Группа с таким кодом не найдена")
    cnt = conn.execute("SELECT COUNT(*) FROM chat_members WHERE chat_id=?", (chat["id"],)).fetchone()[0]
    if cnt >= 50:
        conn.close()
        return bad("В группе максимум 50 участников")
    if conn.execute("SELECT id FROM chat_members WHERE chat_id=? AND user_id=?",
                    (chat["id"], u["id"])).fetchone():
        conn.close()
        return bad("Ты уже в этой группе")
    conn.execute("INSERT INTO chat_members(chat_id, user_id, role, joined_at) VALUES(?,?,'member',?)",
                 (chat["id"], u["id"], now()))
    conn.commit()
    conn.close()
    sys_msg(chat["id"], f"{u['username']} присоединился к группе по коду")
    return jsonify({"ok": True, "chat_id": chat["id"]})


@app.get("/groups/<int:cid>")
def group_info(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    if not me:
        return bad("Нет доступа", 403)
    chat = get_chat(cid)
    if not chat["is_group"]:
        return bad("Это не группа")
    conn = get_conn()
    rows = conn.execute(
        "SELECT m.user_id, m.role, m.custom_title, us.username, us.status "
        "FROM chat_members m JOIN users us ON us.id=m.user_id WHERE m.chat_id=? ORDER BY m.joined_at",
        (cid,)).fetchall()
    conn.close()
    online_threshold = time.time() - 70
    members = [{"id": r["user_id"], "username": r["username"], "status": r["status"],
                "role": r["role"], "custom_title": r["custom_title"],
                "online": last_seen.get(r["user_id"], 0) > online_threshold} for r in rows]
    is_owner = me["role"] == "owner"
    show_code = is_owner or can(chat, me, "invite_code")
    return jsonify({
        "id": chat["id"], "name": chat["name"], "admin_title": chat["admin_title"],
        "admin_permissions": get_perms(chat), "members": members,
        "my_role": me["role"], "is_owner": is_owner,
        "invite_code": chat["invite_code"] if show_code else None,
        "can": {"add_members": is_owner or can(chat, me, "add_members"),
                "kick": is_owner or can(chat, me, "kick"),
                "delete_msgs": is_owner or can(chat, me, "delete_msgs"),
                "rename": is_owner or can(chat, me, "rename")}
    })


@app.post("/groups/<int:cid>/members")
def group_add_member(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    chat = get_chat(cid)
    if not me or not chat["is_group"]:
        return bad("Нет доступа", 403)
    if not can(chat, me, "add_members"):
        return bad("Недостаточно прав для добавления участников", 403)
    d = request.get_json(silent=True) or {}
    nick = (d.get("username") or "").strip()
    conn = get_conn()
    target = conn.execute("SELECT * FROM users WHERE username=?", (nick,)).fetchone()
    if not target:
        conn.close()
        return bad("Пользователь не найден")
    tid = target["id"]
    if conn.execute("SELECT id FROM chat_members WHERE chat_id=? AND user_id=?",
                    (cid, tid)).fetchone():
        conn.close()
        return bad("Он уже в группе")
    cnt = conn.execute("SELECT COUNT(*) FROM chat_members WHERE chat_id=?", (cid,)).fetchone()[0]
    if cnt >= 50:
        conn.close()
        return bad("В группе максимум 50 участников")
    # Приватность: кто может добавлять пользователя в группы
    if target["group_add_mode"] == "nobody":
        conn.close()
        return bad(f"{nick} запретил добавлять его в группы — он может вступить сам по коду")
    if target["group_add_mode"] == "friends" and not is_friend(u["id"], tid):
        conn.close()
        return bad(f"{nick} разрешает добавлять в группы только своим друзьям")
    conn.execute("INSERT INTO chat_members(chat_id, user_id, role, joined_at) VALUES(?,?,'member',?)",
                 (cid, tid, now()))
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} добавил {nick}")
    return jsonify({"ok": True})


@app.delete("/groups/<int:cid>/members/<int:uid>")
def group_kick(cid, uid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    chat = get_chat(cid)
    if not me or not chat["is_group"]:
        return bad("Нет доступа", 403)
    victim = member_row(cid, uid)
    if not victim:
        return bad("Участник не найден")
    if victim["role"] == "owner":
        return bad("Владельца группы исключить нельзя")
    if me["role"] == "owner":
        pass
    elif me["role"] == "admin" and can(chat, me, "kick") and victim["role"] == "member":
        pass
    else:
        return bad("Недостаточно прав для исключения", 403)
    if uid == u["id"]:
        return bad("Себя можно только исключить через «Покинуть группу»")
    conn = get_conn()
    conn.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (cid, uid))
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} исключил {nick_of(uid)}")
    return jsonify({"ok": True})


@app.post("/groups/<int:cid>/role")
def group_role(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    chat = get_chat(cid)
    if not me or not chat["is_group"]:
        return bad("Нет доступа", 403)
    if me["role"] != "owner":
        return bad("Роли меняет только владелец", 403)
    d = request.get_json(silent=True) or {}
    uid, action = d.get("user_id"), d.get("action")
    title = (d.get("title") or "").strip()[:20]
    victim = member_row(cid, uid)
    if not victim or victim["role"] == "owner":
        return bad("Нельзя менять роль владельца")
    conn = get_conn()
    if action == "promote":
        conn.execute("UPDATE chat_members SET role='admin', custom_title=? WHERE chat_id=? AND user_id=?",
                     (title, cid, uid))
        conn.commit()
        conn.close()
        shown = title or chat["admin_title"]
        sys_msg(cid, f"{u['username']} назначил {nick_of(uid)} админом ({shown})")
    elif action == "demote":
        conn.execute("UPDATE chat_members SET role='member', custom_title='' WHERE chat_id=? AND user_id=?",
                     (cid, uid))
        conn.commit()
        conn.close()
        sys_msg(cid, f"{u['username']} разжаловал {nick_of(uid)} до участника")
    else:
        conn.close()
        return bad("Неизвестное действие")
    return jsonify({"ok": True})


@app.put("/groups/<int:cid>")
def group_rename(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    chat = get_chat(cid)
    if not me or not chat["is_group"]:
        return bad("Нет доступа", 403)
    if not can(chat, me, "rename"):
        return bad("Недостаточно прав для переименования", 403)
    name = (request.get_json(silent=True) or {}).get("name", "").strip()[:40]
    if len(name) < 2:
        return bad("Название группы: от 2 до 40 символов")
    old = chat["name"]
    conn = get_conn()
    conn.execute("UPDATE chats SET name=? WHERE id=?", (name, cid))
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} переименовал группу: «{old}» → «{name}»")
    return jsonify({"ok": True})


@app.put("/groups/<int:cid>/permissions")
def group_permissions(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    chat = get_chat(cid)
    if not me or not chat["is_group"]:
        return bad("Нет доступа", 403)
    if me["role"] != "owner":
        return bad("Изменять права может только владелец", 403)
    d = (request.get_json(silent=True) or {}).get("permissions", {})
    clean = {k: bool(d.get(k)) for k in DEFAULT_PERMS}
    conn = get_conn()
    conn.execute("UPDATE chats SET admin_permissions=? WHERE id=?", (json.dumps(clean), cid))
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} обновил права админов группы")
    return jsonify({"ok": True})


@app.post("/groups/<int:cid>/leave")
def group_leave(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    if not me:
        return bad("Ты не участник этой группы")
    conn = get_conn()
    conn.execute("DELETE FROM chat_members WHERE chat_id=? AND user_id=?", (cid, u["id"]))
    left = conn.execute("SELECT * FROM chat_members WHERE chat_id=? ORDER BY joined_at", (cid,)).fetchall()
    if not left:
        conn.execute("DELETE FROM reactions WHERE message_id IN (SELECT id FROM messages WHERE chat_id=?)", (cid,))
        conn.execute("DELETE FROM message_hidden WHERE message_id IN (SELECT id FROM messages WHERE chat_id=?)", (cid,))
        conn.execute("DELETE FROM messages WHERE chat_id=?", (cid,))
        conn.execute("DELETE FROM chats WHERE id=?", (cid,))
        conn.commit()
        conn.close()
        return jsonify({"ok": True, "chat_deleted": True})
    if me["role"] == "owner":
        heir = None
        for r in left:
            if r["role"] == "admin":
                heir = r
                break
        if not heir:
            heir = left[0]
        conn.execute("UPDATE chat_members SET role='owner', custom_title='' WHERE id=?", (heir["id"],))
        new_owner = nick_of(heir["user_id"])
        conn.commit()
        conn.close()
        sys_msg(cid, f"{u['username']} покинул группу. Новый владелец — {new_owner}")
        return jsonify({"ok": True, "new_owner": new_owner})
    conn.commit()
    conn.close()
    sys_msg(cid, f"{u['username']} покинул группу")
    return jsonify({"ok": True})


@app.delete("/groups/<int:cid>")
def group_delete(cid):
    u, err = need_auth()
    if err:
        return err
    me = member_row(cid, u["id"])
    if not me or me["role"] != "owner":
        return bad("Удалить группу может только владелец", 403)
    conn = get_conn()
    conn.execute("DELETE FROM reactions WHERE message_id IN (SELECT id FROM messages WHERE chat_id=?)", (cid,))
    conn.execute("DELETE FROM message_hidden WHERE message_id IN (SELECT id FROM messages WHERE chat_id=?)", (cid,))
    conn.execute("DELETE FROM messages WHERE chat_id=?", (cid,))
    conn.execute("DELETE FROM chat_members WHERE chat_id=?", (cid,))
    conn.execute("DELETE FROM chats WHERE id=?", (cid,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------- Лента событий ----------

@app.get("/events")
def events():
    u, err = need_auth()
    if err:
        return err
    conn = get_conn()
    rows = conn.execute(
        "SELECT m.id, m.created_at, m.content, c.name FROM messages m "
        "JOIN chat_members mm ON mm.chat_id=m.chat_id AND mm.user_id=? "
        "JOIN chats c ON c.id=m.chat_id "
        "WHERE m.content_type='system' AND m.id > mm.last_read_id "
        "ORDER BY m.id DESC LIMIT 15", (u["id"],)).fetchall()
    conn.close()
    return jsonify({"events": [{"id": r["id"], "text": dec(r["content"]),
                                "chat": r["name"] or "личный чат", "created_at": r["created_at"]}
                               for r in rows]})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
