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

CREATE_ALERTS_TABLE = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    rule_name   TEXT NOT NULL,
    mitre       TEXT,
    severity    TEXT,
    group_value TEXT,
    count       INTEGER,
    message     TEXT NOT NULL
)
"""


def init_db(db_path=DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(CREATE_TABLE)
    conn.execute(CREATE_ALERTS_TABLE)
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


def save_alert(conn, alert):
    conn.execute(
        "INSERT INTO alerts (created_at, rule_id, rule_name, mitre, severity, "
        "group_value, count, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            alert["created_at"],
            alert["rule_id"],
            alert["rule_name"],
            alert.get("mitre"),
            alert.get("severity"),
            alert.get("group_value"),
            alert.get("count"),
            alert["message"],
        ),
    )
    conn.commit()


def recent_alerts(conn, limit=10):
    return conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


if __name__ == "__main__":
    conn = init_db()
    rows = recent_events(conn, limit=20)
    print(f"[*] {DB_PATH} - showing {len(rows)} most recent events\n")
    for row in rows:
        print(f"{row['received_at']}  {row['host']:<15} {row['event']:<13} "
              f"user={row['user'] or '-':<10} from {row['src_ip'] or '-'}:{row['port'] or '-'}")

    alerts = recent_alerts(conn, limit=20)
    print(f"\n[*] showing {len(alerts)} most recent alerts\n")
    for a in alerts:
        print(f"{a['created_at']}  [{a['severity'] or '-'}] {a['mitre'] or '-':<6} {a['message']}")
    conn.close()
