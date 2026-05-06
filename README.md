# Mini SIEM Project

## Overview
A lightweight Security Information and Event Management (SIEM) prototype built in Python.  
It simulates log ingestion, detects brute-force attacks, and stores security events for later analysis using SQLite.

This project demonstrates core cybersecurity concepts such as log parsing, behavioral detection, and security analytics.

---

## Features
- Log parsing from structured log files
- Brute-force attack detection (threshold-based rule engine)
- Persistent storage using SQLite
- Security analytics (top attacking IP, failed login counts)
- Modular architecture (parser, database, analytics separation)

---

## Detection Logic
The system flags an IP as suspicious if it generates:
- 3 or more failed login attempts within the log dataset

---

## Tech Stack
- Python
- SQLite
- Standard library only (no external dependencies)

---

## How to Run
```bash
python main.py