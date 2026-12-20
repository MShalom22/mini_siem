import sqlite3

def init_db():
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    # Create logs table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            user TEXT,
            ip TEXT
        )
    """)

    # Create alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            reason TEXT
        )
    """)

    # Nullable identifiers preserve existing records during migration.
    for table in ("logs", "alerts"):
        columns = {row[1] for row in cursor.execute(f"PRAGMA table_info({table})")}
        if "source_id" not in columns:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN source_id TEXT")
        cursor.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS {table}_source_id ON {table}(source_id)")

    conn.commit()
    conn.close()

def insert_log(log):
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO logs (timestamp, event_type, user, ip, source_id)
        VALUES (?, ?, ?, ?, ?) ON CONFLICT(source_id) DO NOTHING
    """, (log["timestamp"], log["event_type"], log["user"], log["ip"], log.get("source_id")))

    conn.commit()
    conn.close()

def insert_alert(log, reason):
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO alerts (timestamp, ip, reason, source_id)
        VALUES (?, ?, ?, ?) ON CONFLICT(source_id) DO NOTHING
    """, (log["timestamp"], log["ip"], reason, log.get("source_id")))

    conn.commit()
    conn.close()