# LogSentry
### Authentication Log Analyzer & Brute-Force Detection System

LogSentry is a Python-based cybersecurity project that analyzes authentication log files and detects suspicious login activity that may indicate a brute-force attack. It supports a custom log format and Linux authentication log format, provides a Streamlit dashboard, and allows security alerts to be exported in CSV and JSON formats.

The project was developed in four stages: basic log parsing, brute-force detection, Linux authentication log support with alert exports, and a visual security dashboard.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Brute-Force Detection Rule](#brute-force-detection-rule)
- [Supported Log Formats](#supported-log-formats)
- [Project Structure](#project-structure)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Alert Exports](#alert-exports)
- [Testing](#testing)
- [Limitations](#limitations)
- [Ethical Use](#ethical-use)

---

## Project Overview

Authentication logs record login activity, including successful and failed attempts. Manually checking a large log file can take time and make suspicious patterns difficult to notice.

LogSentry automates the review process. It reads a supplied log file, extracts important login details, checks failed login activity, and presents the results through a dashboard.

**Main information extracted from log records:**
- Timestamp
- Username
- IP address
- Login status (successful or failed)

**Development environment:** Kali Linux  
**Main language:** Python  
**Dashboard:** Streamlit

## Features

- Parses authentication logs line by line.
- Extracts timestamps, usernames, IP addresses, and login results.
- Supports custom authentication log format.
- Supports Linux authentication log format.
- Counts successful and failed login attempts.
- Detects repeated failed login attempts using a time-based rule.
- Identifies suspicious IP addresses and usernames.
- Skips malformed records and reports invalid records.
- Displays login statistics and charts in a Streamlit dashboard.
- Exports alerts in CSV and JSON formats.
- Includes an incident summary in `INCIDENT.md`.
- Includes automated tests.

## How It Works

1. The user provides or uploads an authentication log file.
2. LogSentry reads the file line by line.
3. The parser extracts the available login information.
4. Invalid records are skipped and counted.
5. The system analyzes failed login attempts.
6. The detection logic checks for repeated failures within the configured time window.
7. The dashboard displays statistics, charts, and suspicious activity alerts.
8. The user can download alert data in CSV or JSON format.

**Workflow:**

`Log File → Parsing → Validation → Failed Login Analysis → Detection → Dashboard and Alert Export`

## Brute-Force Detection Rule

The implemented detection rule is:

> **Five or more failed login attempts within two minutes trigger a suspicious activity alert.**

LogSentry checks failed login activity and highlights suspicious sources or usernames according to the implemented detection logic.

An alert is an indicator that activity should be reviewed. It does not, by itself, prove that an attack was successful.

## Supported Log Formats

### 1. Custom Authentication Log

The project includes `sample_auth.log`, which contains generated sample authentication records for testing.

### 2. Linux Authentication Log

The project also supports Linux authentication log records through the `authlog` format option. The sample Linux-format file included in the project is `sample_authlog.log`.

The original custom format remains supported.

## Project Structure

```text
LogSentry/
├── alerts.csv
├── alerts.json
├── app.py
├── INCIDENT.md
├── logsentry.py
├── README.md
├── requirements.txt
├── sample_auth.log
├── sample_authlog.log
├── test_logsentry.py
├── screenshots/
│   ├── 1 test passed.png
│   ├── 2 main dashboard.png
│   ├── 3 custom format resutl.png
│   ├── 4 custom format graphs.png
│   ├── 5 custom format source intelligence.png
│   ├── 6 linux format result.png
│   ├── 7 linux format graphs.png
│   └── 8 linux format source intelligence.png
└── venv/
```

**Main files:**

| File | Description |
|---|---|
| `logsentry.py` | Core log parsing and analysis logic. |
| `app.py` | Streamlit dashboard. |
| `sample_auth.log` | Generated custom-format sample logs. |
| `sample_authlog.log` | Sample Linux authentication log records. |
| `alerts.csv` | CSV alert output. |
| `alerts.json` | JSON alert output. |
| `INCIDENT.md` | Incident summary and recommendations. |
| `test_logsentry.py` | Automated tests. |
| `requirements.txt` | Python project dependencies. |
| `screenshots/` | Screenshots showing tests and dashboard results. |

## Screenshots

The following screenshots show the project testing and dashboard output. Images are stored in the `screenshots` folder.

### 1. Automated Test Result

![LogSentry automated test result](screenshots/1%20test%20passed.png)

### 2. Main Dashboard

![LogSentry main dashboard](screenshots/2%20main%20dashboard.png)

### 3. Custom Log Format – Analysis Result

![Custom format analysis result](screenshots/3%20custom%20format%20resutl.png)

### 4. Custom Log Format – Graphs

![Custom format graphs](screenshots/4%20custom%20format%20graphs.png)

### 5. Custom Log Format – Source Intelligence

![Custom format source intelligence](screenshots/5%20custom%20format%20source%20intelligence.png)

### 6. Linux Log Format – Analysis Result

![Linux format analysis result](screenshots/6%20linux%20format%20result.png)

### 7. Linux Log Format – Graphs

![Linux format graphs](screenshots/7%20linux%20format%20graphs.png)

### 8. Linux Log Format – Source Intelligence

![Linux format source intelligence](screenshots/8%20linux%20format%20source%20intelligence.png)

## Requirements

- Python 3
- pip
- A supported authentication log file

The project dependencies are listed in `requirements.txt`.

## Installation

Open a terminal and move to the project directory.

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it on Linux:

```bash
source venv/bin/activate
```

Install the required packages:

```bash
pip install -r requirements.txt
```

## Usage

### Run the Streamlit Dashboard

From the project directory, run:

```bash
streamlit run app.py
```

The dashboard will open in your web browser. Upload a supported authentication log file to view its analysis.

### Run the Parser

For the custom log format:

```bash
python logsentry.py sample_auth.log
```

For Linux authentication log format:

```bash
python logsentry.py sample_authlog.log --format authlog
```

The parser can also be run with its supported command-line options. Use the command-line help to view the options available in the current version:

```bash
python logsentry.py --help
```

## Alert Exports

LogSentry provides alert information in two formats:

- **`alerts.csv`** – stores alert data in CSV format.
- **`alerts.json`** – stores alert data in JSON format.

These files make it easier to review and use the detected alert information.

## Testing

The project includes automated tests in `test_logsentry.py`.

Run the tests with:

```bash
pytest -v
```

**Recorded final test result:** 12 tests passed.

The test suite checks the implemented parsing, detection, and error-handling functionality.

## Limitations

- LogSentry analyzes log files provided by the user; it does not capture live network packets.
- It does not automatically block IP addresses.
- An alert is a warning indicator, not confirmation of a successful attack.
- Analysis depends on the information available in the supplied log file.
- Only the log formats supported by the implemented parser can be analyzed correctly.

## Ethical Use

LogSentry is intended for defensive security monitoring, learning, and authorized log analysis.

The sample authentication records included in this project are generated test data. They do not represent real users or real login activity.

Only analyze systems and log files that you own or have explicit permission to access. Unauthorized access, scanning, or attacking systems may be illegal.

---

**LogSentry – Authentication Log Analyzer & Brute-Force Detection System**
