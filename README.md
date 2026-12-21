# LogSentry – Authentication Log Analyzer & VIP Security Dashboard

LogSentry is an educational Python project developed during the SkillMe Cybersecurity Internship. It grows from authentication log parsing to brute-force detection, Linux SSH `auth.log` support, alert exports, and an interactive Streamlit security dashboard.

## Features by week

### Week 1 – Custom Log Analysis
- Reads custom authentication logs line by line.
- Extracts timestamp, username, IP address, and login status using regular expressions.
- Counts valid/invalid records and successful/failed logins.
- Skips malformed records and reports line numbers and reasons.

### Week 2 – Brute-Force Detection
- Counts failed logins per IP address and username.
- Uses a sliding time window and configurable threshold.
- Flags five or more failures within two minutes by default.

### Week 3 – Linux auth.log and Exports
- Supports custom logs and common Linux/OpenSSH SSH authentication log lines.
- Selects the parser using `--format custom` or `--format authlog`.
- Handles missing, empty, unreadable, malformed, and unrelated log lines.
- Exports alerts to CSV and JSON.

### Week 4 – VIP Security Dashboard
- Upload `.log` or `.txt` files through Streamlit.
- Select custom or Linux `auth.log` format.
- View total logins, successful logins, failed logins, and active alerts.
- Explore interactive Streamlit charts charts: failed-login timeline, login-outcome donut chart, and top failed source IPs.
- Review flagged IP addresses, all alerts, parsed records, and skipped lines.
- Download dashboard alerts as CSV or JSON.
- Includes a one-page incident summary in `INCIDENT.md`.
- Premium dark SOC styling with animated entrance, pulsing status indicator, and smooth hover-lift metric cards.

## Project structure

```text
LogSentry/
├── app.py
├── logsentry.py
├── sample_auth.log
├── sample_authlog.log
├── test_logsentry.py
├── INCIDENT.md
├── requirements.txt
├── README.md
├── alerts.csv
├── alerts.json
└── screenshots/
```

## Setup on Kali Linux / Debian / Ubuntu

Use a virtual environment. Do not install Python packages into the system Python.

```bash
sudo apt update
sudo apt install python3-venv -y
cd ~/Documents/Internship/Week\ 1
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If the virtual environment already exists, just activate it and install the requirements.

## Run the dashboard

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit, normally `http://localhost:8501`.

- Upload `sample_auth.log` and choose **Custom**.
- Upload `sample_authlog.log` and choose **Linux auth.log**; use year **2026** for this sample.

## Run the command-line analyzer

```bash
python logsentry.py --format custom
python logsentry.py --format authlog --year 2026
```

A file path can also be supplied:

```bash
python logsentry.py /path/to/auth.log --format authlog --year 2026
```

## Run automated tests

```bash
python -m pytest -v
```

The existing regression suite contains 12 tests for brute-force detection, both parsers, malformed input, and CSV/JSON exports.

## Incident summary

See [`INCIDENT.md`](INCIDENT.md) for the sample SSH incident timeline, detection details, potential impact, and defensive recommendations.

## Ethics and legal notice

**Only analyze logs from systems you own or have written permission to assess.** Accessing, scanning, or attacking systems without authorization is illegal. The included sample logs use fictional usernames and documentation/example IP addresses. Anonymize personal data before sharing any real log-derived material. Alerts are indicators for investigation, not proof of compromise.

## Internship

**SkillMe Cybersecurity Internship – Weeks 1, 2, 3, and 4**  
Project: LogSentry – Authentication Log Analyzer & Security Dashboard


## Week 4 — Responsive VIP dashboard
- Streamlit dashboard with a persistent expandable sidebar and responsive card layout.
- Eight separated KPI cards with subtle entrance and hover-lift animations.
- Failed-login timeline, lightweight login-outcome donut chart, top failed source IPs, and flagged IP table.
- CSV and JSON alert downloads, parsed-record and skipped-line inspection.
- Uses Streamlit and pandas without heavy charting dependencies.

Run locally:
```bash
python -m pip install -r requirements.txt
streamlit run app.py
```
