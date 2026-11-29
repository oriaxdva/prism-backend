from flask import Flask, request, jsonify, session
from flask_cors import CORS
import bcrypt
from database import init_db, get_connection

app = Flask(__name__)
CORS(app, supports_credentials=True, origins=[
    "http://127.0.0.1:5500",
    "http://localhost:5500",
])

# Секретный ключ для сессий (в продакшене вынести в .env!)
app.secret_key = "prism-secret-key-change-in-production"

init_db()


# ---------- Вспомогательное ----------

def get_current_user():
    if "user_id" not in session:
        return None
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    conn.close()
    return dict(row) if row else None


def are_friends(a, b):
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)",
        (a, b, b, a),
    ).fetchone()
    conn.close()
    return row is not None


def notify(user_id, ntype, message):
    conn = get_connection()
    conn.execute(
        "INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
        (user_id, ntype, message),
    )
    conn.commit()
    conn.close()


# ---------- Авторизация ----------

@app.route("/register", methods=["POST"])
def register():
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    password = data.get("password") or ""

    if not nick or not password:
        return jsonify({"error": "Ник и пароль обязательны"}), 400
    if len(nick) < 3 or len(nick) > 20:
        return jsonify({"error": "Ник: от 3 до 20 символов"}), 400
    if len(password) < 6:
        return jsonify({"error": "Пароль: минимум 6 символов"}), 400

    conn = get_connection()
    if conn.execute("SELECT id FROM users WHERE nick = ?", (nick,)).fetchone():
        conn.close()
        return jsonify({"error": "Такой ник уже занят"}), 409

    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    cur = conn.execute("INSERT INTO users (nick, password_hash) VALUES (?, ?)", (nick, password_hash))
    conn.commit()
    user_id = cur.lastrowid
    conn.close()

    session["user_id"] = user_id
    session["nick"] = nick
    return jsonify({"success": True, "user_id": user_id, "nick": nick}), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.json or {}
    nick = (data.get("nick") or "").strip()
    password = data.get("password") or ""

    if not nick or not password:
        return jsonify({"error": "Ник и пароль обязательны"}), 400

    conn = get_connection()
    row = conn.execute("SELECT id, password_hash FROM users WHERE nick = ?", (nick,)).fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "Неверный ник или пароль"}), 401

    if not bcrypt.checkpw(password.encode("utf-8"), row["password_hash"].encode("utf-8")):
        return jsonify({"error": "Неверный ник или пароль"}), 401

    session["user_id"] = row["id"]
    session["nick"] = nick
    return jsonify({"success": True, "user_id": row["id"], "nick": nick}), 200


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True}), 200


@app.route("/me")
def me():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    return jsonify({"user_id": user["id"], "nick": user["nick"]}), 200


@app.route("/profile", methods=["GET"])
def profile_get():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    return jsonify({
        "nick": user["nick"],
        "hide_online_status": bool(user["hide_online_status"]),
        "hide_read_receipts": bool(user["hide_read_receipts"]),
        "only_friends_can_dm": bool(user["only_friends_can_dm"]),
        "accent_color": user["accent_color"],
        "avatar_url": user["avatar_url"],
        "status_text": user["status_text"],
    }), 200


@app.route("/profile", methods=["PUT"])
def profile_update():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401

    data = request.json or {}
    allowed = ["hide_online_status", "hide_read_receipts",
               "only_friends_can_dm", "accent_color", "status_text"]
    sets, vals = [], []
    for key in allowed:
        if key in data:
            v = data[key]
            if key in ("hide_online_status", "hide_read_receipts", "only_friends_can_dm"):
                v = 1 if v else 0
            sets.append(f"{key} = ?")
            vals.append(v)
    if sets:
        vals.append(user["id"])
        conn = get_connection()
        conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE id = ?", vals)
        conn.commit()
        conn.close()
    return jsonify({"success": True}), 200


# ---------- Статистика ----------

@app.route("/stats")
def stats():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = user["id"]
    conn = get_connection()
    c = conn.cursor()
    my_messages = c.execute(
        "SELECT COUNT(*) FROM messages WHERE sender_id=? OR receiver_id=?", (uid, uid)
    ).fetchone()[0]
    unread = c.execute(
        "SELECT COUNT(*) FROM messages WHERE receiver_id=? AND read=0", (uid,)
    ).fetchone()[0]
    total_users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    friends = c.execute(
        """SELECT COUNT(*) FROM friends f
           WHERE f.user_id=? AND EXISTS(
             SELECT 1 FROM friends g WHERE g.user_id=f.friend_id AND g.friend_id=f.user_id
           )""",
        (uid,),
    ).fetchone()[0]
    conn.close()
    return jsonify({
        "total_messages": my_messages,
        "unread": unread,
        "total_users": total_users,
        "total_friends": friends,
    })


# ---------- Друзья и поиск ----------

@app.route("/users/search")
def users_search():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    q = (request.args.get("q") or "").strip()
    conn = get_connection()
    if q:
        rows = conn.execute(
            "SELECT id, nick, status_text FROM users WHERE nick LIKE ? AND id != ? LIMIT 20",
            (f"%{q}%", user["id"]),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, nick, status_text FROM users WHERE id != ? LIMIT 20",
            (user["id"],),
        ).fetchall()

    result = []
    uid = user["id"]
    for r in rows:
        rid = r["id"]
        if are_friends(uid, rid):
            rel = "friend"
        elif conn.execute(
            "SELECT 1 FROM friend_requests WHERE from_user=? AND to_user=? AND status='pending'",
            (uid, rid),
        ).fetchone():
            rel = "pending"
        elif conn.execute(
            "SELECT 1 FROM friend_requests WHERE from_user=? AND to_user=? AND status='pending'",
            (rid, uid),
        ).fetchone():
            rel = "incoming"
        else:
            rel = "none"
        result.append({"id": rid, "nick": r["nick"], "status_text": r["status_text"], "relation": rel})
    conn.close()
    return jsonify({"users": result})


@app.route("/friends/request", methods=["POST"])
def friend_request_send():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    target_id = data.get("user_id")

    conn = get_connection()
    target = conn.execute("SELECT id, nick FROM users WHERE id = ?", (target_id,)).fetchone()
    if not target or target["id"] == user["id"]:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if are_friends(user["id"], target["id"]):
        conn.close()
        return jsonify({"error": "Вы уже друзья"}), 409
    if conn.execute(
        "SELECT 1 FROM friend_requests WHERE from_user=? AND to_user=? AND status='pending'",
        (user["id"], target["id"]),
    ).fetchone():
        conn.close()
        return jsonify({"error": "Заявка уже отправлена"}), 409

    conn.execute(
        "INSERT OR IGNORE INTO friend_requests (from_user, to_user) VALUES (?, ?)",
        (user["id"], target["id"]),
    )
    conn.commit()
    conn.close()
    notify(target["id"], "friend_request", f"Заявка в друзья от {user['nick']}")
    return jsonify({"success": True}), 201


@app.route("/friends/respond", methods=["POST"])
def friend_request_respond():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    req_id = data.get("request_id")
    action = data.get("action")  # accept | decline

    conn = get_connection()
    req = conn.execute(
        "SELECT * FROM friend_requests WHERE id=? AND to_user=? AND status='pending'",
        (req_id, user["id"]),
    ).fetchone()
    if not req:
        conn.close()
        return jsonify({"error": "Заявка не найдена"}), 404

    if action == "accept":
        conn.execute(
            "INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)",
            (req["from_user"], user["id"]),
        )
        conn.execute(
            "INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)",
            (user["id"], req["from_user"]),
        )
        conn.execute("UPDATE friend_requests SET status='accepted' WHERE id=?", (req_id,))
        conn.commit()
        conn.close()
        notify(req["from_user"], "friend_accepted", f"{user['nick']} принял заявку в друзья")
    else:
        conn.execute("UPDATE friend_requests SET status='declined' WHERE id=?", (req_id,))
        conn.commit()
        conn.close()
    return jsonify({"success": True}), 200


@app.route("/friends")
def friends_list():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = user["id"]
    conn = get_connection()
    friends = conn.execute(
        """SELECT u.id, u.nick, u.status_text,
                  (SELECT COUNT(*) FROM messages m
                    WHERE m.sender_id=u.id AND m.receiver_id=? AND m.read=0) AS unread
           FROM friends f JOIN users u ON u.id = f.friend_id
           WHERE f.user_id = ?
           ORDER BY u.nick""",
        (uid, uid),
    ).fetchall()
    requests = conn.execute(
        """SELECT r.id, u.id AS from_id, u.nick AS from_nick
           FROM friend_requests r JOIN users u ON u.id = r.from_user
           WHERE r.to_user = ? AND r.status = 'pending'
           ORDER BY r.created_at DESC""",
        (uid,),
    ).fetchall()
    conn.close()
    return jsonify({
        "friends": [dict(r) for r in friends],
        "requests": [dict(r) for r in requests],
    })


# ---------- Сообщения ----------

@app.route("/messages/<int:peer_id>")
def get_messages(peer_id):
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401

    conn = get_connection()
    peer = conn.execute(
        "SELECT id, nick, status_text, only_friends_can_dm, hide_read_receipts FROM users WHERE id=?",
        (peer_id,),
    ).fetchone()
    if not peer:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if peer["only_friends_can_dm"] and not are_friends(user["id"], peer_id):
        conn.close()
        return jsonify({"error": "Этот пользователь принимает сообщения только от друзей"}), 403

    rows = conn.execute(
        """SELECT id, sender_id, receiver_id, content, sent_at, read
           FROM messages
           WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)
           ORDER BY sent_at ASC, id ASC""",
        (user["id"], peer_id, peer_id, user["id"]),
    ).fetchall()

    # входящие помечаем прочитанными
    conn.execute(
        "UPDATE messages SET read=1 WHERE sender_id=? AND receiver_id=?",
        (peer_id, user["id"]),
    )
    conn.commit()
    conn.close()
    return jsonify({
        "peer": {
            "id": peer["id"],
            "nick": peer["nick"],
            "status_text": peer["status_text"],
            "hide_read_receipts": bool(peer["hide_read_receipts"]),
        },
        "messages": [dict(r) for r in rows],
        "me": user["id"],
    })


@app.route("/messages/send", methods=["POST"])
def send_message():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    peer_id = data.get("peer_id")
    content = (data.get("content") or "").strip()

    if not peer_id or not content:
        return jsonify({"error": "Нужны получатель и текст"}), 400
    if len(content) > 2000:
        return jsonify({"error": "Сообщение слишком длинное (макс. 2000)"}), 400

    conn = get_connection()
    peer = conn.execute(
        "SELECT id, only_friends_can_dm FROM users WHERE id=?", (peer_id,)
    ).fetchone()
    if not peer:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if peer["only_friends_can_dm"] and not are_friends(user["id"], peer_id):
        conn.close()
        return jsonify({"error": "Пользователь принимает сообщения только от друзей"}), 403

    cur = conn.execute(
        "INSERT INTO messages (sender_id, receiver_id, content, delivered, read) VALUES (?, ?, ?, 1, 0)",
        (user["id"], peer_id, content),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True}), 201


@app.route("/chats")
def chats_list():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = user["id"]
    conn = get_connection()
    rows = conn.execute(
        """SELECT u.id AS peer_id, u.nick, u.status_text,
                  (SELECT content FROM messages m
                    WHERE (m.sender_id=? AND m.receiver_id=u.id)
                       OR (m.sender_id=u.id AND m.receiver_id=?)
                    ORDER BY m.id DESC LIMIT 1) AS last_message,
                  (SELECT COUNT(*) FROM messages m
                    WHERE m.sender_id=u.id AND m.receiver_id=? AND m.read=0) AS unread
           FROM users u
           WHERE u.id != ? AND (
               EXISTS(SELECT 1 FROM messages m
                      WHERE (m.sender_id=? AND m.receiver_id=u.id)
                         OR (m.sender_id=u.id AND m.receiver_id=?))
               OR EXISTS(SELECT 1 FROM friends f WHERE f.user_id=? AND f.friend_id=u.id)
           )
           ORDER BY unread DESC, u.nick""",
        (uid, uid, uid, uid, uid, uid, uid),
    ).fetchall()
    conn.close()
    return jsonify({"chats": [dict(r) for r in rows]})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
