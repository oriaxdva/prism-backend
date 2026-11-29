# -*- coding: utf-8 -*-
"""Prism: база данных + мягкая миграция."""
import sqlite3, os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "prism.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nick TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  recovery_code_hash TEXT,
  group_add_mode TEXT DEFAULT 'friends',
  failed_attempts INTEGER DEFAULT 0,
  locked_until REAL DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  device TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime')),
  last_seen TEXT DEFAULT (datetime('now','localtime')),
  expires_at REAL
);
CREATE TABLE IF NOT EXISTS security_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  event TEXT,
  ip TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS friends(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, friend_id INTEGER,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS friend_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER, to_id INTEGER,
  status TEXT DEFAULT 'pending',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user1_id INTEGER, user2_id INTEGER,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS chat_reads(
  chat_id INTEGER, user_id INTEGER, last_read_id INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_type TEXT DEFAULT 'dm',
  chat_id INTEGER NOT NULL,
  sender_id INTEGER,
  content TEXT,
  content_type TEXT DEFAULT 'text',
  forwarded_from_id INTEGER,
  edited INTEGER DEFAULT 0,
  deleted INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS message_hidden(
  message_id INTEGER, user_id INTEGER
);
CREATE TABLE IF NOT EXISTS reactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER, user_id INTEGER, emoji TEXT
);
CREATE TABLE IF NOT EXISTS groups(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT, owner_id INTEGER, invite_code TEXT,
  admin_permissions TEXT DEFAULT '{}',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS group_members(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id INTEGER, user_id INTEGER,
  role TEXT DEFAULT 'member', title TEXT DEFAULT '',
  joined_at TEXT DEFAULT (datetime('now','localtime')),
  last_read_id INTEGER DEFAULT 0
);
"""

# колонки users, которые могли появиться в новых версиях
USER_COLS = {"recovery_code_hash": "TEXT", "group_add_mode": "TEXT DEFAULT 'friends'",
             "failed_attempts": "INTEGER DEFAULT 0", "locked_until": "REAL DEFAULT 0"}
MSG_COLS = {"chat_type": "TEXT DEFAULT 'dm'", "forwarded_from_id": "INTEGER",
            "edited": "INTEGER DEFAULT 0", "deleted": "INTEGER DEFAULT 0"}

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def _cols(conn, table):
    return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]

def migrate():
    conn = get_conn()
    for stmt in SCHEMA.strip().split(";"):
        if stmt.strip():
            conn.execute(stmt)
    # users: старое имя колонки username -> nick
    if "users" in [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
        cols = _cols(conn, "users")
        if "username" in cols and "nick" not in cols:
            conn.execute("ALTER TABLE users RENAME COLUMN username TO nick")
        cols = _cols(conn, "users")
        for col, typ in USER_COLS.items():
            if col not in cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    # messages
    if "messages" in [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
        cols = _cols(conn, "messages")
        for col, typ in MSG_COLS.items():
            if col not in cols:
                conn.execute(f"ALTER TABLE messages ADD COLUMN {col} {typ}")
    conn.commit()
    conn.close()

if __name__ == "__main__":
    migrate()
    print("DB ready:", DB_PATH)
