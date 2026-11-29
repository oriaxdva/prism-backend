
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "prism.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nick TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS friends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    friend_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS friend_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_user INTEGER NOT NULL,
    to_user INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER,
    receiver_id INTEGER,
    chat_id INTEGER,
    content TEXT NOT NULL,
    sent_at TEXT DEFAULT (datetime('now','localtime')),
    read INTEGER DEFAULT 0,
    edited INTEGER DEFAULT 0,
    deleted INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    emoji TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS message_hidden (
    message_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    PRIMARY KEY (message_id, user_id)
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS chats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    owner_id INTEGER NOT NULL,
    invite_code TEXT UNIQUE NOT NULL,
    created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS chat_members (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT DEFAULT 'member',
    last_read_id INTEGER DEFAULT 0,
    joined_at TEXT DEFAULT (datetime('now','localtime')),
    PRIMARY KEY (chat_id, user_id)
);
"""


def _add_column(conn, table, column, decl):
    cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)]
    if column not in cols:
        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, decl))


def init_db():
    conn = get_connection()
    conn.executescript(SCHEMA)
    # Мягкая миграция старых баз: добавляем поля, если их нет
    _add_column(conn, "users", "status", "TEXT DEFAULT ''")
    _add_column(conn, "users", "accent_color", "TEXT DEFAULT 'cyan'")
    _add_column(conn, "users", "only_friends_can_dm", "INTEGER DEFAULT 0")
    _add_column(conn, "users", "hide_status", "INTEGER DEFAULT 0")
    _add_column(conn, "users", "hide_reads", "INTEGER DEFAULT 0")
    _add_column(conn, "users", "recovery_code_hash", "TEXT")
    _add_column(conn, "users", "last_seen", "TEXT")
    _add_column(conn, "messages", "chat_id", "INTEGER")
    _add_column(conn, "messages", "edited", "INTEGER DEFAULT 0")
    _add_column(conn, "messages", "deleted", "INTEGER DEFAULT 0")
    _add_column(conn, "notifications", "created_at", "TEXT")
    conn.commit()
    conn.close()
