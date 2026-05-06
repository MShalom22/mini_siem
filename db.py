import sqlite3

def init_db():
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    # Recreate logs table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            user TEXT,
            ip TEXT
        )
    """)

    # Recreate alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            reason TEXT
        )
    """)

    # Clear old data (for now)
    cursor.execute("DROP TABLE IF EXISTS logs")
    cursor.execute("DROP TABLE IF EXISTS alerts")

    conn.commit()
    conn.close()

def insert_log(log):
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO logs (timestamp, event_type, user, ip)
        VALUES (?, ?, ?, ?)
    """, (log["timestamp"], log["event_type"], log["user"], log["ip"]))

    conn.commit()
    conn.close()

def insert_alert(log, reason):
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO alerts (timestamp, ip, reason)
        VALUES (?, ?, ?)
    """, (log["timestamp"], log["ip"], reason))

    conn.commit()
    conn.close()