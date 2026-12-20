from datetime import datetime
from ipaddress import ip_address


def parse_log(line):
    """Parse one authentication event or raise ValueError."""
    parts = line.strip().split()
    if len(parts) != 5:
        raise ValueError("Expected five log fields")
    date, time, event_type, user_field, ip_field = parts
    timestamp = f"{date} {time}"
    datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
    if not user_field.startswith("user=") or not user_field[5:]:
        raise ValueError("Missing user field")
    if not ip_field.startswith("ip="):
        raise ValueError("Missing IP field")
    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "user": user_field[5:],
        "ip": str(ip_address(ip_field[3:])),
    }
