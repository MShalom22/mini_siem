import unittest

from parser import parse_log


class ParserTests(unittest.TestCase):
    def test_valid_event(self):
        event = parse_log("2026-04-30 10:15:23 LOGIN_FAILED user=admin ip=192.0.2.1")
        self.assertEqual(event, {
            "timestamp": "2026-04-30 10:15:23",
            "event_type": "LOGIN_FAILED",
            "user": "admin",
            "ip": "192.0.2.1",
        })

    def test_ipv6(self):
        event = parse_log("2026-04-30 10:15:23 LOGIN_SUCCESS user=demo ip=2001:db8::1")
        self.assertEqual(event["ip"], "2001:db8::1")

    def test_invalid_events(self):
        for line in (
            "",
            "incomplete",
            "2026-02-30 10:15:23 LOGIN_FAILED user=admin ip=192.0.2.1",
            "2026-04-30 10:15:23 LOGIN_FAILED user= ip=192.0.2.1",
            "2026-04-30 10:15:23 LOGIN_FAILED name=admin ip=192.0.2.1",
            "2026-04-30 10:15:23 LOGIN_FAILED user=admin ip=invalid",
        ):
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    parse_log(line)
