import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "prism.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # чтобы обращаться к полям по имени
    return conn


def init_db():
    """Создаёт таблицы, если их нет."""
    conn = get_connection()
    cursor = conn.cursor()

    # Пользователи: ник уникальный, пароли в хэше, приватность — флаги
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nick TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            hide_online_status BOOLEAN DEFAULT 0,
            hide_read_receipts BOOLEAN DEFAULT 0,
            only_friends_can_dm BOOLEAN DEFAULT 0,
            accent_color TEXT DEFAULT 'cyan',
            avatar_url TEXT DEFAULT '',
            status_text TEXT DEFAULT ''
        )
    """)

    # Друзья (двусторонняя связь: обе строки добавляются при подтверждении)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS friends (
            user_id INTEGER NOT NULL,
            friend_id INTEGER NOT NULL,
            PRIMARY KEY (user_id, friend_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (friend_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    # Заявки в друзья
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS friend_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user INTEGER NOT NULL,
            to_user INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(from_user, to_user),
            FOREIGN KEY (from_user) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (to_user) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    # Сообщения
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            sent_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            delivered BOOLEAN DEFAULT 0,
            read BOOLEAN DEFAULT 0
        )
    """)

    # Уведомления (системные события)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            type TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_read BOOLEAN DEFAULT 0
        )
    """)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("База данных инициализирована:", DB_PATH)
