# Mini SIEM

A small Python security-event monitoring prototype that ingests structured authentication logs, detects repeated failed logins and stores events and alerts in SQLite.

## Quick start

Targets Python 3.11–3.13; no third-party packages.

```sh
python main.py
python -m unittest discover -s tests -v
```

Run from the repository root. The application reads `data/logs.txt` and writes `siem.db` locally.

## Architecture

- `main.py`: ingestion and source event identity
- `detection.py`: sliding-window detection
- `parser.py`: structured log parsing
- `db.py`: SQLite schema and persistence
- `analytics.py`: alert and failed-login summaries
- `tests/`: database, parser and detection tests
- `.github/workflows/tests.yml`: automated Python test matrix

## Detection rule

An alert is generated when an IP reaches three failed login attempts within a five-minute sliding window during one ingestion run. The detector accepts configurable threshold and window parameters. This is a heuristic, not proof of an attack. Malformed entries are skipped with a line-number warning.

## Limitations

Repeated imports of an unchanged file use stable source identifiers to avoid duplicate stored events and alerts. Renaming or reordering files can change identities; legacy records lack identifiers. Detection is batch-based and does not correlate across separate input files. Automated test execution is configured; see Actions for results. This is an educational prototype, not a production SIEM. Use only synthetic or authorized logs.
