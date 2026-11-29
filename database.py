import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "prism.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.executescript("""
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  recovery_code_hash TEXT,
  status TEXT DEFAULT '',
  theme TEXT DEFAULT 'midnight',
  privacy_messages_only_friends INTEGER DEFAULT 0,
  group_add_mode TEXT DEFAULT 'friends',
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS friend_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER, to_id INTEGER, created_at TEXT
);
CREATE TABLE IF NOT EXISTS friendships(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_a INTEGER, user_b INTEGER, created_at TEXT
);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  is_group INTEGER DEFAULT 0,
  name TEXT,
  invite_code TEXT,
  admin_title TEXT DEFAULT 'Админ',
  admin_permissions TEXT DEFAULT '{}',
  created_by INTEGER,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS chat_members(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER, user_id INTEGER,
  role TEXT DEFAULT 'member',
  custom_title TEXT DEFAULT '',
  joined_at TEXT,
  last_read_id INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER, sender_id INTEGER,
  content TEXT,
  content_type TEXT DEFAULT 'text',
  forwarded_from_id INTEGER,
  edited INTEGER DEFAULT 0,
  deleted INTEGER DEFAULT 0,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS reactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER, user_id INTEGER, emoji TEXT
);
CREATE TABLE IF NOT EXISTS message_hidden(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER, user_id INTEGER
);
""")

    # Мягкая миграция: добавляем недостающие колонки, старые данные не трогаем
    tables = ("users", "chats", "chat_members", "messages")
    cols = {t: [r[1] for r in c.execute(f"PRAGMA table_info({t})")] for t in tables}

    def add(table, col, decl):
        if col not in cols.get(table, []):
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

    add("users", "recovery_code_hash", "TEXT")
    add("users", "status", "TEXT DEFAULT ''")
    add("users", "theme", "TEXT DEFAULT 'midnight'")
    add("users", "privacy_messages_only_friends", "INTEGER DEFAULT 0")
    add("users", "group_add_mode", "TEXT DEFAULT 'friends'")
    add("chats", "admin_title", "TEXT DEFAULT 'Админ'")
    add("chats", "admin_permissions", "TEXT DEFAULT '{}'")
    add("messages", "forwarded_from_id", "INTEGER")
    add("messages", "content_type", "TEXT DEFAULT 'text'")
    add("chat_members", "custom_title", "TEXT DEFAULT ''")
    add("chat_members", "last_read_id", "INTEGER DEFAULT 0")

    conn.commit()
    conn.close()


init_db()
