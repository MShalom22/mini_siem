import hashlib
import os
import sys
from parser import parse_log
from detection import detect_brute_force
from db import init_db, insert_log, insert_alert
from analytics import get_all_alerts, get_top_attacker, count_failed_logins

def read_logs():
    events = []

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

            identity = f"{log_path}:{line_number}:{line.rstrip()}"
            log["source_id"] = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            print(log)

            insert_log(log)

            events.append(log)

    for event in detect_brute_force(events):
        print(f"Suspicious failed login activity from {event['ip']}")
        insert_alert(event, "Failed login threshold reached within five minutes")

if __name__ == "__main__":
    init_db()
    read_logs()

    get_all_alerts()
    get_top_attacker()
    count_failed_logins()