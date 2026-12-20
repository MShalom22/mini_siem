from collections import defaultdict, deque
from datetime import datetime, timedelta


def detect_brute_force(events, threshold=3, window_seconds=300):
    """Yield threshold-crossing failed login events in timestamp order."""
    if threshold < 1 or window_seconds < 1:
        raise ValueError("Threshold and window must be positive")
    window = timedelta(seconds=window_seconds)
    attempts = defaultdict(deque)
    failures = (event for event in events if event["event_type"] == "LOGIN_FAILED")
    for event in sorted(failures, key=lambda item: item["timestamp"]):
        timestamp = datetime.strptime(event["timestamp"], "%Y-%m-%d %H:%M:%S")
        queue = attempts[event["ip"]]
        while queue and timestamp - queue[0] > window:
            queue.popleft()
        queue.append(timestamp)
        if len(queue) == threshold:
            yield event
