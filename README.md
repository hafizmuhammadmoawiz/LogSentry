# LogSentry – Authentication Log Analyzer & Brute-Force Detector

LogSentry is a beginner-friendly Python project developed during the SkillMe Cybersecurity Internship. Week 1 introduced authentication log parsing. Week 2 extends the same project with time-based failed-login detection.

## Features

### Week 1 – Log Analysis
- Reads an authentication log line by line.
- Extracts timestamp, username, IP address, and login status using regex named groups.
- Stores valid records as dictionaries.
- Counts total, valid, and invalid records.
- Counts successful and failed logins.
- Reports unique IP addresses and usernames.
- Skips malformed records and reports their line numbers and reasons.

### Week 2 – Brute-Force Detection
- Converts timestamps into Python `datetime` objects.
- Counts failed logins per IP address and per username.
- Displays the top five IP addresses and usernames by failed-login count.
- Flags an IP address with at least five failed logins inside a two-minute window.
- Also reports username-based bursts using the same configurable rule.
- Uses a sliding-window check after sorting failure timestamps.

## Project Structure

```text
LogSentry/
├── logsentry.py
├── sample_auth.log
├── test_logsentry.py
└── README.md
```

## Requirements

- Python 3.8 or newer
- `pytest` (only needed to run automated tests)

The main program uses Python standard-library modules only.

## Configuration

Open `logsentry.py` and change these values near the top of the file:

```python
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
TOP_N = 5
```

For example, setting `FAILURE_THRESHOLD = 6` changes the detection rule to six or more failures within the configured time window.

## Run the Project

Keep `logsentry.py` and `sample_auth.log` in the same folder, then run:

```bash
python3 logsentry.py
```

You can also provide another log-file path:

```bash
python3 logsentry.py path/to/another_auth.log
```

The program first prints each line as it is read, then displays the Week 1 analysis report and the Week 2 detection report.

## Run Automated Tests

Install pytest if it is not already installed:

```bash
python3 -m pip install pytest
```

On Kali Linux, if pip installation is restricted by the system Python environment, use a virtual environment:

```bash
sudo apt update
sudo apt install python3-venv -y
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pytest
```

Run tests from the project folder:

```bash
python3 -m pytest -v
```

Tests cover a five-failure burst inside two minutes, five failures spread over an hour, successful logins, username-based detection, malformed entries, and threshold behavior.

## Sample Log Data

`sample_auth.log` contains generated sample authentication events, including malformed records for parser validation and a burst of failed attempts from `192.168.1.10` for detection testing. All usernames and events are fictional.

## Ethics and Legal Notice

**Only analyze logs from systems you own or have written permission to assess.** Accessing, scanning, or attacking systems without authorization is illegal. This project uses generated sample logs for educational purposes only.

## Learning Objectives

- Python file handling, lists, dictionaries, and `Counter`
- Regular expressions and named groups
- Timestamp parsing with `datetime`
- Sorting events and sliding time windows
- Threshold-based brute-force detection
- Writing automated tests with `pytest`

## Internship

**SkillMe Cybersecurity Internship – Week 1 and Week 2**  
Project: LogSentry – Authentication Log Analyzer & Brute-Force Detector
