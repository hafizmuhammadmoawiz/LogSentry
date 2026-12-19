# LogSentry – Authentication Log Analyzer & Brute-Force Detector

LogSentry is an educational Python project developed during the SkillMe Cybersecurity Internship. It grows across three weeks: custom authentication log parsing, time-window brute-force detection, and Linux SSH `auth.log` support with CSV/JSON exports.

## Features

### Week 1 – Custom Log Analysis
- Reads the custom authentication log format line by line.
- Extracts timestamp, username, IP address, and login status using regular expressions.
- Counts total, valid, and invalid records, successful and failed logins, unique IPs, and usernames.
- Skips malformed records and reports line numbers and reasons.

### Week 2 – Brute-Force Detection
- Counts failed logins per IP and username.
- Uses a configurable sliding time window and threshold.
- Displays the top five IPs by failed login count.
- Flags repeated failures within the configured time window.

### Week 3 – Linux auth.log and Exports
- Supports the original custom format and common Linux/OpenSSH `auth.log` SSH password events.
- Selects the parser with `--format custom` or `--format authlog`.
- Handles missing, empty, unreadable, malformed, and unrelated log lines with clear messages.
- Exports alerts to `alerts.csv` and `alerts.json`.
- Prints a readable terminal summary.

## Project Structure

```text
LogSentry/
├── logsentry.py
├── sample_auth.log
├── sample_authlog.log
├── test_logsentry.py
├── README.md
├── alerts.csv       # generated on run
└── alerts.json      # generated on run
```

## Requirements
- Python 3.8 or newer
- `pytest` to run automated tests (optional for normal use)

The main program uses Python standard-library modules only.

## Run the custom log format

```bash
python3 logsentry.py --format custom
```

Or provide a file:

```bash
python3 logsentry.py sample_auth.log --format custom
```

## Run Linux auth.log format

Use the fictional included sample:

```bash
python3 logsentry.py --format authlog
```

Or provide a file:

```bash
python3 logsentry.py /path/to/auth.log --format authlog
```

Traditional syslog timestamps omit the year. LogSentry uses the current year by default. For archived logs, specify the year:

```bash
python3 logsentry.py sample_authlog.log --format authlog --year 2026
```

On Ubuntu/Debian, authentication logs are commonly stored at `/var/log/auth.log` and may require elevated read permission. Only analyze logs from systems you own or are authorized to assess. Never commit real authentication logs or personal information.

## Alert exports

Each successful run creates or overwrites `alerts.csv` and `alerts.json`. Each alert includes `time`, `ip`, `user`, `count`, and `rule_name`. IP-based and username-based burst alerts are exported. If no alerts are found, CSV still has its header and JSON contains an empty array.

Choose other output paths if needed:

```bash
python3 logsentry.py --format authlog --csv reports/alerts.csv --json reports/alerts.json
```

The output directory must already exist.

## Detection configuration

Edit the values near the top of `logsentry.py`:

```python
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
TOP_N = 5
```

The default rule flags five or more failed attempts by the same IP or username within two minutes.

## Automated tests

Install pytest if needed:

```bash
sudo apt install python3-pytest -y
```

Run:

```bash
python3 -m pytest -v
```

Tests cover Week 2 sliding-window behavior and Week 3 auth.log parsing and CSV/JSON exports.

## Ethics and Legal Notice

**Only analyze logs from systems you own or have written permission to assess.** Accessing, scanning, or attacking systems without authorization is illegal. Included log files use fictional usernames and documentation/example IP addresses. Anonymize personal data before sharing any real log-derived material.

## Internship

**SkillMe Cybersecurity Internship – Weeks 1, 2, and 3**  
Project: LogSentry – Authentication Log Analyzer & Brute-Force Detector
