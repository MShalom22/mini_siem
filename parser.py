def parse_log(line):
    parts = line.strip().split()

    timestamp = parts[0] + " " + parts[1]
    event_type = parts[2]

    user = parts[3].split("=")[1]
    ip = parts[4].split("=")[1]

    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "user": user,
        "ip": ip
    }