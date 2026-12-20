import unittest

from detection import detect_brute_force


def event(time, ip="192.0.2.1", kind="LOGIN_FAILED"):
    return {"timestamp": "2026-01-01 " + time, "ip": ip, "event_type": kind}


class DetectionTests(unittest.TestCase):
    def test_threshold_within_window(self):
        events = [event("00:00:00"), event("00:01:00"), event("00:05:00")]
        self.assertEqual(list(detect_brute_force(events)), [events[-1]])

    def test_outside_window(self):
        events = [event("00:00:00"), event("00:03:00"), event("00:06:00")]
        self.assertEqual(list(detect_brute_force(events)), [])

    def test_separate_ips_and_success(self):
        events = [event("00:00:00"), event("00:01:00", "192.0.2.2"),
                  event("00:02:00", kind="LOGIN_SUCCESS")]
        self.assertEqual(list(detect_brute_force(events)), [])

    def test_out_of_order_and_no_repeated_alert(self):
        events = [event("00:03:00"), event("00:00:00"),
                  event("00:02:00"), event("00:01:00")]
        self.assertEqual(list(detect_brute_force(events)), [events[2]])

    def test_new_burst_after_window(self):
        events = [event(t) for t in ("00:00:00", "00:01:00", "00:02:00",
                                    "00:10:00", "00:11:00", "00:12:00")]
        self.assertEqual(list(detect_brute_force(events)), [events[2], events[5]])
