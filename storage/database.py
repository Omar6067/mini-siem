import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "siem.db"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    host        TEXT NOT NULL,
    event       TEXT NOT NULL,
    user        TEXT,
    src_ip      TEXT,
    port        INTEGER,
    raw         TEXT NOT NULL
)
"""


def init_db(db_path=DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(CREATE_TABLE)
    conn.commit()
    return conn


def save_event(conn, event, received_at, host, raw):
    conn.execute(
        "INSERT INTO events (received_at, host, event, user, src_ip, port, raw) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            received_at,
            host,
            event["event"],
            event.get("user"),
            event.get("src_ip"),
            event.get("port"),
            raw,
        ),
    )
    conn.commit()


def recent_events(conn, limit=10):
    return conn.execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


if __name__ == "__main__":
    conn = init_db()
    rows = recent_events(conn, limit=20)
    print(f"[*] {DB_PATH} - showing {len(rows)} most recent events\n")
    for row in rows:
        print(f"{row['received_at']}  {row['host']:<15} {row['event']:<13} "
              f"user={row['user'] or '-':<10} from {row['src_ip'] or '-'}:{row['port'] or '-'}")
    conn.close()
