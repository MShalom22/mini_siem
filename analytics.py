import sqlite3

def get_all_alerts():
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("SELECT timestamp, ip, reason FROM alerts")
    alerts = cursor.fetchall()

    conn.close()

    print("\n🚨 Alerts:")
    for alert in alerts:
        print(alert)

def get_top_attacker():
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT ip, COUNT(*) as failures
        FROM logs
        WHERE event_type = 'LOGIN_FAILED'
        GROUP BY ip
        ORDER BY failures DESC
        LIMIT 1
    """)

    result = cursor.fetchone()
    conn.close()

    if result:
        print(f"\n🔥 Most suspicious IP: {result[0]} with {result[1]} failed attempts")

def count_failed_logins():
    conn = sqlite3.connect("siem.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*) 
        FROM logs
        WHERE event_type = 'LOGIN_FAILED'
    """)

    count = cursor.fetchone()[0]
    conn.close()

    print(f"\n❌ Total failed logins: {count}")