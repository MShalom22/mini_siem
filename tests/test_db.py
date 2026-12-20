import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from db import init_db, insert_log, insert_alert


class DatabaseInitializationTests(unittest.TestCase):
    def setUp(self):
        self.original_dir = Path.cwd()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(os.chdir, self.original_dir)
        os.chdir(self.temp_dir.name)

    def test_initialization_creates_tables(self):
        init_db()
        with sqlite3.connect('siem.db') as conn:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
        self.assertTrue({'logs', 'alerts'}.issubset(tables))

    def test_duplicate_source_identity(self):
        init_db()
        event = {"timestamp": "2026-01-01 00:00:00",
                 "event_type": "LOGIN_FAILED", "user": "demo",
                 "ip": "192.0.2.1", "source_id": "source-line-1"}
        for _ in range(2):
            insert_log(event)
            insert_alert(event, "test")
        insert_log(dict(event, source_id="source-line-2"))
        with sqlite3.connect("siem.db") as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)

    def test_reinitialization_preserves_records(self):
        event = {'timestamp': '2026-01-01 00:00:00',
                 'event_type': 'LOGIN_FAILED', 'user': 'demo',
                 'ip': '192.0.2.1'}
        init_db()
        insert_log(event)
        insert_alert(event, 'test alert')
        init_db()
        with sqlite3.connect('siem.db') as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM logs').fetchone()[0], 1)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0], 1)


if __name__ == '__main__':
    unittest.main()
