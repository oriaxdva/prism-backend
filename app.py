from flask import Flask, request, jsonify, session
from flask_cors import CORS
import bcrypt
from database import init_db, get_connection

app = Flask(__name__)
CORS(app, supports_credentials=True)

app.secret_key = "prism-secret-key-change-in-production"

init_db()

def ensure_extra_tables():
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS friend_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user INTEGER NOT NULL,
            to_user INTEGER NOT NULL
        )
    """)
    conn.commit()
    conn.close()

ensure_extra_tables()

# ---------- Регистрация / вход ----------

@app.route("/register", methods=["POST"])
def register():
    data = request.json or {}
    nick = data.get("nick", "").strip()
    password = data.get("password", "")

    if not nick or not password:
        return jsonify({"error": "Ник и пароль обязательны"}), 400
    if len(nick) > 30:
        return jsonify({"error": "Ник слишком длинный (максимум 30 символов)"}), 400
    if len(password) < 6:
        return jsonify({"error": "Пароль должен быть минимум 6 символов"}), 400

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE nick = ?", (nick,))
    if cursor.fetchone():
        conn.close()
        return jsonify({"error": "Такой ник уже занят"}), 409

    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")
    cursor.execute("INSERT INTO users (nick, password_hash) VALUES (?, ?)", (nick, password_hash))
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()

    session["user_id"] = user_id
    session["nick"] = nick
    return jsonify({"success": True, "user_id": user_id, "nick": nick}), 201

@app.route("/login", methods=["POST"])
def login():
    data = request.json or {}
    nick = data.get("nick", "").strip()
    password = data.get("password", "")

    if not nick or not password:
        return jsonify({"error": "Ник и пароль обязательны"}), 400

    conn = get_connection()
    row = conn.execute("SELECT id, password_hash, nick FROM users WHERE nick = ?", (nick,)).fetchone()
    conn.close()

    if not row or not bcrypt.checkpw(password.encode("utf-8"), row["password_hash"].encode("utf-8")):
        return jsonify({"error": "Неверный ник или пароль"}), 401

    session["user_id"] = row["id"]
    session["nick"] = row["nick"]
    return jsonify({"success": True, "user_id": row["id"], "nick": row["nick"]}), 200

@app.route("/profile", methods=["GET"])
def profile():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    conn = get_connection()
    row = conn.execute("""
        SELECT nick, hide_online_status, hide_read_receipts, only_friends_can_dm,
               accent_color, avatar_url, status_text
        FROM users WHERE id = ?
    """, (session["user_id"],)).fetchone()
    conn.close()
    if not row:
        session.clear()
        return jsonify({"error": "Сессия истекла"}), 401
    return jsonify({
        "nick": row["nick"],
        "hide_online_status": bool(row["hide_online_status"]),
        "hide_read_receipts": bool(row["hide_read_receipts"]),
        "only_friends_can_dm": bool(row["only_friends_can_dm"]),
        "accent_color": row["accent_color"],
        "avatar_url": row["avatar_url"],
        "status_text": row["status_text"],
    }), 200

@app.route("/profile", methods=["PUT"])
def update_profile():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = session["user_id"]
    data = request.json or {}

    conn = get_connection()

    # Смена ника
    if "nick" in data:
        nick = (data["nick"] or "").strip()
        if not nick:
            conn.close()
            return jsonify({"error": "Ник не может быть пустым"}), 400
        if len(nick) > 30:
            conn.close()
            return jsonify({"error": "Ник слишком длинный (максимум 30 символов)"}), 400
        if nick != session.get("nick"):
            taken = conn.execute(
                "SELECT id FROM users WHERE nick = ? AND id != ?", (nick, uid)).fetchone()
            if taken:
                conn.close()
                return jsonify({"error": "Такой ник уже занят"}), 409
            conn.execute("UPDATE users SET nick = ? WHERE id = ?", (nick, uid))
            session["nick"] = nick

    # Настройки приватности
    for field in ("hide_online_status", "hide_read_receipts", "only_friends_can_dm"):
        if field in data:
            conn.execute(
                "UPDATE users SET %s = ? WHERE id = ?" % field,
                (1 if data[field] else 0, uid))

    if "accent_color" in data:
        conn.execute("UPDATE users SET accent_color = ? WHERE id = ?", (data["accent_color"], uid))
    if "status_text" in data:
        conn.execute("UPDATE users SET status_text = ? WHERE id = ?", (data["status_text"], uid))

    conn.commit()
    row = conn.execute("SELECT nick, accent_color, status_text FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return jsonify({"success": True, "nick": row["nick"],
                    "accent_color": row["accent_color"], "status_text": row["status_text"]})

@app.route("/profile/password", methods=["POST"])
def change_password():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")

    if len(new_password) < 6:
        return jsonify({"error": "Новый пароль должен быть минимум 6 символов"}), 400

    conn = get_connection()
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not row or not bcrypt.checkpw(old_password.encode("utf-8"), row["password_hash"].encode("utf-8")):
        conn.close()
        return jsonify({"error": "Старый пароль неверный"}), 403

    new_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, session["user_id"]))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Пароль обновлён"}), 200

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True}), 200

@app.route("/me", methods=["GET"])
def me():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    return jsonify({"user_id": session["user_id"], "nick": session["nick"]}), 200

# ---------- Статистика ----------

@app.route("/stats", methods=["GET"])
def get_stats():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = session["user_id"]
    conn = get_connection()
    total_messages = conn.execute("""
        SELECT COUNT(*) FROM messages WHERE sender_id = ? OR receiver_id = ?
    """, (uid, uid)).fetchone()[0]
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_friends = conn.execute("""
        SELECT COUNT(*) FROM friends WHERE user_id = ? OR friend_id = ?
    """, (uid, uid)).fetchone()[0]
    unread = conn.execute(
        "SELECT COUNT(*) FROM messages WHERE receiver_id = ? AND read = 0", (uid,)).fetchone()[0]
    conn.close()
    return jsonify({"total_messages": total_messages, "total_users": total_users,
                    "total_friends": total_friends, "unread": unread, "status": "online"})

# ---------- Поиск людей ----------

@app.route("/users/search", methods=["GET"])
def users_search():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        return jsonify({"users": []})
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, nick FROM users WHERE nick LIKE ? AND id != ? LIMIT 10",
        (q + "%", session["user_id"])).fetchall()
    conn.close()
    return jsonify({"users": [{"id": r["id"], "nick": r["nick"]} for r in rows]})

# ---------- Заявки в друзья ----------

@app.route("/friends/request", methods=["POST"])
def friend_request():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    to_id = data.get("user_id")
    if not to_id or to_id == session["user_id"]:
        return jsonify({"error": "Некорректный запрос"}), 400
    conn = get_connection()
    if not conn.execute("SELECT id FROM users WHERE id = ?", (to_id,)).fetchone():
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    dup = conn.execute("""
        SELECT 1 FROM friend_requests WHERE from_user=? AND to_user=?
        UNION SELECT 1 FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)
    """, (session["user_id"], to_id, session["user_id"], to_id, to_id, session["user_id"])).fetchone()
    if dup:
        conn.close()
        return jsonify({"error": "Заявка уже отправлена или вы уже друзья"}), 409
    conn.execute("INSERT INTO friend_requests (from_user, to_user) VALUES (?, ?)",
                 (session["user_id"], to_id))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (to_id, "friend_request", f"Пользователь {session['nick']} хочет добавить вас в друзья"))
    conn.commit()
    conn.close()
    return jsonify({"success": True}), 201

@app.route("/friends/requests", methods=["GET"])
def incoming_requests():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    conn = get_connection()
    rows = conn.execute("""
        SELECT fr.id, u.id AS uid, u.nick FROM friend_requests fr
        JOIN users u ON u.id = fr.from_user WHERE fr.to_user = ?
    """, (session["user_id"],)).fetchall()
    conn.close()
    return jsonify({"requests": [{"id": r["id"], "uid": r["uid"], "nick": r["nick"]} for r in rows]})

@app.route("/friends/accept", methods=["POST"])
def accept_request():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    req_id = data.get("request_id")
    conn = get_connection()
    row = conn.execute("SELECT from_user, to_user FROM friend_requests WHERE id = ?", (req_id,)).fetchone()
    if not row or row["to_user"] != session["user_id"]:
        conn.close()
        return jsonify({"error": "Заявка не найдена"}), 404
    conn.execute("INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?), (?, ?)",
                 (row["to_user"], row["from_user"], row["from_user"], row["to_user"]))
    conn.execute("DELETE FROM friend_requests WHERE id = ?", (req_id,))
    conn.execute("INSERT INTO notifications (user_id, type, message) VALUES (?, ?, ?)",
                 (row["from_user"], "friend_accepted", f"{session['nick']} принял вашу заявку в друзья"))
    conn.commit()
    conn.close()
    return jsonify({"success": True})

# ---------- Друзья ----------

@app.route("/friends", methods=["GET"])
def list_friends():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = session["user_id"]
    conn = get_connection()
    rows = conn.execute("""
        SELECT DISTINCT u.id, u.nick FROM friends f
        JOIN users u ON (u.id = f.friend_id AND f.user_id = ?) OR (u.id = f.user_id AND f.friend_id = ?)
    """, (uid, uid)).fetchall()
    conn.close()
    return jsonify({"friends": [{"id": r["id"], "nick": r["nick"]} for r in rows]})

# ---------- Сообщения ----------

@app.route("/messages", methods=["POST"])
def send_message():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    data = request.json or {}
    to_id = data.get("to")
    content = (data.get("content") or "").strip()
    if not to_id or not content:
        return jsonify({"error": "Нет получателя или текста"}), 400
    if len(content) > 2000:
        return jsonify({"error": "Сообщение слишком длинное"}), 400
    conn = get_connection()
    recv = conn.execute("SELECT only_friends_can_dm FROM users WHERE id = ?", (to_id,)).fetchone()
    if not recv:
        conn.close()
        return jsonify({"error": "Пользователь не найден"}), 404
    if recv["only_friends_can_dm"]:
        are_friends = conn.execute("""
            SELECT 1 FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)
        """, (session["user_id"], to_id, to_id, session["user_id"])).fetchone()
        if not are_friends:
            conn.close()
            return jsonify({"error": "Этот пользователь принимает сообщения только от друзей"}), 403
    conn.execute("INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)",
                 (session["user_id"], to_id, content))
    conn.commit()
    conn.close()
    return jsonify({"success": True}), 201

@app.route("/messages/<int:friend_id>", methods=["GET"])
def get_chat(friend_id):
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = session["user_id"]
    conn = get_connection()
    rows = conn.execute("""
        SELECT id, sender_id, receiver_id, content, sent_at FROM messages
        WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)
        ORDER BY id
    """, (uid, friend_id, friend_id, uid)).fetchall()
    conn.execute("UPDATE messages SET read=1 WHERE sender_id=? AND receiver_id=?", (friend_id, uid))
    conn.commit()
    conn.close()
    return jsonify({"messages": [
        {"id": r["id"], "sender_id": r["sender_id"], "content": r["content"], "sent_at": r["sent_at"]}
        for r in rows
    ]})

@app.route("/chats", methods=["GET"])
def chat_list():
    if "user_id" not in session:
        return jsonify({"error": "Требуется авторизация"}), 401
    uid = session["user_id"]
    conn = get_connection()
    friends = conn.execute("""
        SELECT DISTINCT u.id, u.nick FROM friends f
        JOIN users u ON (u.id = f.friend_id AND f.user_id = ?) OR (u.id = f.user_id AND f.friend_id = ?)
    """, (uid, uid)).fetchall()
    unread_rows = conn.execute(
        "SELECT sender_id, COUNT(*) AS c FROM messages WHERE receiver_id=? AND read=0 GROUP BY sender_id",
        (uid,)).fetchall()
    conn.close()
    unread = {r["sender_id"]: r["c"] for r in unread_rows}
    return jsonify({"chats": [
        {"id": f["id"], "nick": f["nick"], "unread": unread.get(f["id"], 0)} for f in friends
    ]})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
