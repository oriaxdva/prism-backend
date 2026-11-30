# database.py — Prism: схема, шифрование ключом, мягкая миграция
import os
import sqlite3
import secrets

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "prism.db")
KEY_PATH = os.path.join(BASE_DIR, "secret.key")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nick TEXT NOT NULL UNIQUE,
  pass_hash TEXT NOT NULL,
  secret_hash TEXT,
  avatar_color TEXT DEFAULT '#7cf7ff',
  created_at TEXT DEFAULT (datetime('now','localtime')),
  failed_attempts INTEGER DEFAULT 0,
  lock_until TEXT,
  idle_timeout INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL,
  device TEXT DEFAULT '',
  ip TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now','localtime')),
  last_seen TEXT DEFAULT (datetime('now','localtime')),
  revoked INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL DEFAULT 'private',
  name TEXT,
  owner_id INTEGER REFERENCES users(id),
  expires_at TEXT,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS chat_members(
  chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT DEFAULT 'member',
  last_read INTEGER DEFAULT 0,
  joined_at TEXT DEFAULT (datetime('now','localtime')),
  PRIMARY KEY(chat_id, user_id)
);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content_enc TEXT DEFAULT '',
  content_type TEXT DEFAULT 'text',
  attachment TEXT,
  attachment_name_enc TEXT,
  is_deleted INTEGER DEFAULT 0,
  edited INTEGER DEFAULT 0,
  forwarded_from_id INTEGER,
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS friends(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  friend_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id, friend_id)
);
CREATE TABLE IF NOT EXISTS friend_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT DEFAULT 'pending',
  created_at TEXT DEFAULT (datetime('now','localtime')),
  UNIQUE(from_user, to_user)
);
CREATE TABLE IF NOT EXISTS polls(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER NOT NULL UNIQUE REFERENCES messages(id) ON DELETE CASCADE,
  question_enc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS poll_options(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  poll_id INTEGER NOT NULL REFERENCES polls(id) ON DELETE CASCADE,
  option_enc TEXT NOT NULL,
  pos INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS poll_votes(
  poll_id INTEGER NOT NULL REFERENCES polls(id) ON DELETE CASCADE,
  option_id INTEGER NOT NULL REFERENCES poll_options(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(poll_id, user_id)
);
CREATE TABLE IF NOT EXISTS checklists(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER NOT NULL UNIQUE REFERENCES messages(id) ON DELETE CASCADE,
  title_enc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checklist_items(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checklist_id INTEGER NOT NULL REFERENCES checklists(id) ON DELETE CASCADE,
  item_enc TEXT NOT NULL,
  done INTEGER DEFAULT 0,
  pos INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pinned(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
  message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  pinned_at TEXT DEFAULT (datetime('now','localtime')),
  UNIQUE(chat_id, message_id)
);
CREATE TABLE IF NOT EXISTS reactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  emoji TEXT NOT NULL,
  UNIQUE(message_id, user_id, emoji)
);
CREATE TABLE IF NOT EXISTS security_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  event TEXT NOT NULL,
  ip TEXT DEFAULT '',
  severity TEXT DEFAULT 'info',
  created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS bans(
  ip TEXT PRIMARY KEY,
  until TEXT,
  reason TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value TEXT
);
CREATE INDEX IF NOT EXISTS idx_msg_chat ON messages(chat_id, id);
CREATE INDEX IF NOT EXISTS idx_sess_user ON sessions(user_id, revoked);
CREATE INDEX IF NOT EXISTS idx_slog_time ON security_log(created_at);
"""

# колонки, которые нельзя добавлять через ALTER (UNIQUE) — только пересборка
_NO_ALTER = {"nick"}


def get_key() -> bytes:
    """Fernet-ключ для шифрования контента; создаётся один раз."""
    if not os.path.exists(KEY_PATH):
        with open(KEY_PATH, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(32))
    with open(KEY_PATH, "r", encoding="utf-8") as f:
        return f.read().strip().encode()


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _rebuild_users(conn: sqlite3.Connection):
    """users — единственная таблица с UNIQUE-колонкой: пересобираем с переносом данных."""
    old_cols = _table_columns(conn, "users")
    cur = conn.cursor()
    cur.execute("ALTER TABLE users RENAME TO users_old")
    # создаём свежую users по эталону (блок уже содержит id, без дубликата)
    block = SCHEMA.split("CREATE TABLE IF NOT EXISTS users(")[1].split(");")[0]
    cur.execute("CREATE TABLE users(" + block + ");")
    src = []
    if "username" in old_cols:
        src.append(("username", "nick"))
    if "nick" in old_cols:
        src.append(("nick", "nick"))
    if "password" in old_cols:
        src.append(("password", "pass_hash"))
    if "pass_hash" in old_cols:
        src.append(("pass_hash", "pass_hash"))
    if not src:
        cur.execute("DROP TABLE users_old")
        return
    nick_expr = f"COALESCE({', '.join(s for s, d in src if d == 'nick')}, 'user_' || id)"
    pass_expr = f"COALESCE({', '.join(s for s, d in src if d == 'pass_hash')}, '')"
    extra = []
    if "secret_hash" in old_cols:
        extra.append("secret_hash")
    if "avatar_color" in old_cols:
        extra.append("avatar_color")
    if "created_at" in old_cols:
        extra.append("created_at")
    cols = "nick, pass_hash" + (", " + ", ".join(extra) if extra else "")
    sel = f"{nick_expr}, {pass_expr}" + (", " + ", ".join(extra) if extra else "")
    cur.execute(f"INSERT OR IGNORE INTO users({cols}) SELECT {sel} FROM users_old")
    cur.execute("DROP TABLE users_old")


def init_db():
    """Идемпотентная миграция: создаёт недостающее, дополняет колонки, ничего не ломает."""
    conn = get_db()
    cur = conn.cursor()
    have_users = cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='users'").fetchone()

    if have_users:
        cols = _table_columns(conn, "users")
        # старые версии Prism: username/password вместо nick/pass_hash
        if "nick" not in cols or "pass_hash" not in cols:
            _rebuild_users(conn)
        # старый users без UNIQUE-пересборки, но без части колонок
        cols = _table_columns(conn, "users")
        ref = _table_columns(conn, "users")  # после пересборки схема эталонная
        for want in ["secret_hash", "avatar_color", "created_at",
                     "failed_attempts", "lock_until", "idle_timeout"]:
            if want not in cols:
                cur.execute(f"ALTER TABLE users ADD COLUMN {want} "
                            + ("TEXT" if want != "failed_attempts" and want != "idle_timeout" else "INTEGER DEFAULT 0"))

    # все таблицы по эталонной схеме
    cur.executescript(SCHEMA)

    # дозаполняем колонки во всех существующих таблицах (кроме users — уже готова)
    for table in ["sessions", "chats", "chat_members", "messages", "friends",
                  "friend_requests", "polls", "poll_options", "poll_votes",
                  "checklists", "checklist_items", "pinned", "reactions",
                  "security_log", "bans", "meta"]:
        ref_cols = _ref_columns(table)
        have = _table_columns(conn, table)
        for col, ddl in ref_cols.items():
            if col not in have and col not in _NO_ALTER:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    # состояние изоляции по умолчанию
    cur.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('isolation','0')")
    conn.commit()
    conn.close()


def _ref_columns(table: str) -> dict:
    """Эталонные колонки таблицы (имя -> DDL) из SCHEMA."""
    m = re.search(rf"CREATE TABLE IF NOT EXISTS {table}\((.*?)\);", SCHEMA, re.S)
    out = {}
    if not m:
        return out
    for line in m.group(1).split(","):
        line = line.strip()
        if not line or line.startswith(("PRIMARY KEY", "UNIQUE", "FOREIGN")):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2 and not parts[1].upper().startswith("REFERENCES"):
            out[parts[0]] = " ".join(parts[1:])
    return out


import re  # noqa: E402  (используется в _ref_columns)

if __name__ == "__main__":
    init_db()
    print("migrate ok")
