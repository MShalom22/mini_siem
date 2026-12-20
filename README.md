# Mini SIEM

A small Python security-event monitoring prototype that ingests structured authentication logs, detects repeated failed logins and stores events and alerts in SQLite.

## Quick start

Requires Python 3; no third-party packages.

```sh
python main.py
python -m unittest discover -s tests -v
```

Run from the repository root. The application reads `data/logs.txt` and writes `siem.db` locally.

## Architecture

- `main.py`: ingestion and threshold-based detection
- `parser.py`: structured log parsing
- `db.py`: SQLite schema and persistence
- `analytics.py`: alert and failed-login summaries
- `tests/`: database regression tests

## Detection rule

An alert is generated when an IP reaches three failed login attempts during one ingestion run. This is a dataset-wide heuristic, not proof of an attack. It does not currently use a time window.

## Limitations

Repeated ingestion can duplicate stored events. Malformed input handling, configurable detection windows, deduplication and broader test coverage are planned improvements. This is an educational prototype, not a production SIEM. Use only synthetic or authorized logs.
