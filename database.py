"""PRISM DB: схема + мягкая миграция. Старые данные выживают."""
import os, sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "prism.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nick TEXT UNIQUE NOT NULL COLLATE NOCASE,
  pass_hash TEXT NOT NULL,
  secret_hash TEXT,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  failed_attempts INTEGER DEFAULT 0,
  locked_until TEXT,
  idle_timeout INTEGER DEFAULT 0,
  avatar_color TEXT DEFAULT '#7cf7ff'
);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  expires_at TEXT NOT NULL,
  device TEXT DEFAULT '',
  idle_deadline TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS security_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  event TEXT NOT NULL,
  severity TEXT DEFAULT 'info',
  ip TEXT DEFAULT '',
  detail TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS threats(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT DEFAULT '',
  kind TEXT NOT NULL,
  detail TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS bans(
  ip TEXT PRIMARY KEY,
  until TEXT NOT NULL,
  reason TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS friends(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL, friend_id INTEGER NOT NULL,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  UNIQUE(user_id, friend_id)
);
CREATE TABLE IF NOT EXISTS friend_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER NOT NULL, to_id INTEGER NOT NULL,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  UNIQUE(from_id, to_id)
);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL DEFAULT 'private',
  name TEXT DEFAULT '',
  owner_id INTEGER,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  expires_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS chat_members(
  chat_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  role TEXT DEFAULT 'member',
  last_read TEXT DEFAULT '',
  PRIMARY KEY(chat_id, user_id)
);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL,
  sender_id INTEGER NOT NULL,
  content TEXT DEFAULT '',
  content_type TEXT DEFAULT 'text',
  forwarded_from_id INTEGER,
  edited INTEGER DEFAULT 0,
  deleted INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  attachment_path TEXT DEFAULT '',
  attachment_name TEXT DEFAULT '',
  attachment_size INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER NOT NULL, user_id INTEGER NOT NULL, emoji TEXT NOT NULL,
  UNIQUE(message_id, user_id)
);
CREATE TABLE IF NOT EXISTS polls(
  message_id INTEGER PRIMARY KEY,
  question TEXT NOT NULL, options TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS poll_votes(
  message_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  option_idx INTEGER NOT NULL,
  PRIMARY KEY(message_id, user_id)
);
CREATE TABLE IF NOT EXISTS checklists(
  message_id INTEGER PRIMARY KEY, title TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checklist_items(
  message_id INTEGER NOT NULL, idx INTEGER NOT NULL,
  text TEXT NOT NULL, done INTEGER DEFAULT 0,
  PRIMARY KEY(message_id, idx)
);
CREATE TABLE IF NOT EXISTS pinned(
  chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
  PRIMARY KEY(chat_id, message_id)
);
CREATE TABLE IF NOT EXISTS attachments(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  filename TEXT UNIQUE NOT NULL, mime TEXT DEFAULT '', size INTEGER DEFAULT 0,
  uploaded_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_msg_chat ON messages(chat_id, id);
CREATE INDEX IF NOT EXISTS idx_sess_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_log_time ON security_log(created_at);
"""

EXPECTED = {"meta", "users", "sessions", "security_log", "threats", "bans", "friends",
            "friend_requests", "chats", "chat_members", "messages", "reactions", "polls",
            "poll_votes", "checklists", "checklist_items", "pinned", "attachments"}


def _cols(c, table):
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})")}


def init_db():
    c = sqlite3.connect(DB_PATH)
    c.executescript(SCHEMA)
    ucols = _cols(c, "users")
    if "username" in ucols and "nick" not in ucols:
        c.execute("ALTER TABLE users RENAME COLUMN username TO nick")
        ucols = _cols(c, "users")
    adds = {
        "users": {"secret_hash": "TEXT", "failed_attempts": "INTEGER DEFAULT 0",
                  "locked_until": "TEXT", "idle_timeout": "INTEGER DEFAULT 0",
                  "avatar_color": "TEXT DEFAULT '#7cf7ff'"},
        "sessions": {"device": "TEXT DEFAULT ''", "idle_deadline": "TEXT DEFAULT ''"},
        "chats": {"expires_at": "TEXT DEFAULT ''"},
        "chat_members": {"last_read": "TEXT DEFAULT ''"},
        "messages": {"attachment_path": "TEXT DEFAULT ''",
                     "attachment_name": "TEXT DEFAULT ''",
                     "attachment_size": "INTEGER DEFAULT 0"},
        "security_log": {"severity": "TEXT DEFAULT 'info'", "detail": "TEXT DEFAULT ''",
                         "ip": "TEXT DEFAULT ''"},
    }
    for table, cols in adds.items():
        have = _cols(c, table)
        for name, decl in cols.items():
            if name not in have:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    c.commit()
    have_tables = {r[0] for r in c.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    c.close()
    missing = EXPECTED - have_tables
    if missing:
        raise RuntimeError("проверка целостности схемы не пройдена: " + ",".join(sorted(missing)))
    return True


def log_event(user_id, event, severity="info", ip="", detail=""):
    try:
        c = sqlite3.connect(DB_PATH)
        c.execute("INSERT INTO security_log(user_id,event,severity,ip,detail) VALUES(?,?,?,?,?)",
                  (user_id, event, severity, ip, detail[:400]))
        c.commit(); c.close()
    except Exception:
        pass


def log_threat(ip, kind, detail=""):
    try:
        c = sqlite3.connect(DB_PATH)
        c.execute("INSERT INTO threats(ip,kind,detail) VALUES(?,?,?)", (ip, kind, detail[:400]))
        c.commit(); c.close()
    except Exception:
        pass


if __name__ == "__main__":
    init_db()
    print("PRISM DB ready:", DB_PATH)
