import os
import sys
from parser import parse_log
from db import init_db, insert_log, insert_alert
from analytics import get_all_alerts, get_top_attacker, count_failed_logins

def read_logs():
    failed_attempts = {}
    alerted_ips = set()

    log_path = os.path.join("data", "logs.txt")
    with open(log_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                log = parse_log(line)
            except ValueError:
                print(f"Skipping malformed log at line {line_number}", file=sys.stderr)
                continue

            print(log)

            insert_log(log)

            if log["event_type"] == "LOGIN_FAILED":
                ip = log["ip"]

                if ip not in failed_attempts:
                    failed_attempts[ip] = 0

                failed_attempts[ip] += 1

                if failed_attempts[ip] >= 3 and ip not in alerted_ips:
                    print(f"🚨 Brute force detected from {ip} ({failed_attempts[ip]} failed attempts)")

                    insert_alert(log, "Brute force attack detected")

                    alerted_ips.add(ip)

if __name__ == "__main__":
    init_db()
    read_logs()

    get_all_alerts()
    get_top_attacker()
    count_failed_logins()