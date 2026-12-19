"""LogSentry: multi-format authentication log analyzer and brute-force detector."""
import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

LOG_FILE = Path(__file__).with_name("sample_auth.log")
AUTHLOG_FILE = Path(__file__).with_name("sample_authlog.log")
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
TOP_N = 5
CSV_OUTPUT = Path("alerts.csv")
JSON_OUTPUT = Path("alerts.json")

CUSTOM_PATTERN = re.compile(r"^(?P<timestamp>\S+ \S+) username=(?P<username>\S*) ip=(?P<ip>\S+) status=(?P<status>SUCCESS|FAILED)$")
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
SYSLOG_PATTERN = re.compile(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<message>.+)$")
FAILED_PASSWORD_PATTERN = re.compile(r"^Failed password for (?:(?:invalid user)\s+)?(?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+ssh\d+)?$")
ACCEPTED_PASSWORD_PATTERN = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+ssh\d+)?$")
INVALID_USER_PATTERN = re.compile(r"^Invalid user (?P<username>\S+) from (?P<ip>\S+)(?: port \d+)?$")


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def get_invalid_reason(line):
    if not line or not any(x in line for x in ("username=", "ip=", "status=")):
        return "Incorrect log structure"
    match = re.match(r"^(\S+ \S+)", line)
    if not match:
        return "Invalid timestamp"
    try:
        datetime.strptime(match.group(1), TIMESTAMP_FORMAT)
    except ValueError:
        return "Invalid timestamp"
    user = re.search(r"(?:^|\s)username=(\S*)", line)
    if user and not user.group(1):
        return "Missing username"
    if not user:
        return "Incorrect log structure"
    ip = re.search(r"(?:^|\s)ip=(\S+)", line)
    if not ip:
        return "Incorrect log structure"
    if not valid_ip(ip.group(1)):
        return "Invalid IP format"
    if not re.search(r"(?:^|\s)status=(SUCCESS|FAILED)$", line):
        return "Missing status" if "status=" not in line else "Incorrect log structure"
    return "Incorrect log structure"


def parse_log_line(line):
    match = CUSTOM_PATTERN.fullmatch(line.strip())
    if not match:
        return None, get_invalid_reason(line.strip())
    data = match.groupdict()
    try:
        timestamp = datetime.strptime(data["timestamp"], TIMESTAMP_FORMAT)
    except ValueError:
        return None, "Invalid timestamp"
    if not data["username"]:
        return None, "Missing username"
    if not valid_ip(data["ip"]):
        return None, "Invalid IP format"
    return {"timestamp": timestamp, "timestamp_text": data["timestamp"],
            "username": data["username"], "ip": data["ip"], "status": data["status"]}, None


def parse_authlog_line(line, year=None):
    """Parse common OpenSSH auth.log password/success events (syslog year is omitted)."""
    match = SYSLOG_PATTERN.fullmatch(line.strip())
    if not match:
        return None, "Unrecognized auth.log line"
    data = match.groupdict()
    try:
        timestamp = datetime.strptime(
            f"{data['month']} {data['day']} {year or datetime.now().year} {data['clock']}",
            "%b %d %Y %H:%M:%S")
    except ValueError:
        return None, "Invalid auth.log timestamp"
    message = data["message"]
    failed = FAILED_PASSWORD_PATTERN.fullmatch(message)
    accepted = ACCEPTED_PASSWORD_PATTERN.fullmatch(message)
    if failed:
        event, status = failed.groupdict(), "FAILED"
    elif accepted:
        event, status = accepted.groupdict(), "SUCCESS"
    elif INVALID_USER_PATTERN.fullmatch(message):
        return None, "Auth.log invalid-user notice (not a login result)"
    else:
        return None, "Unsupported auth.log event"
    if not valid_ip(event["ip"]):
        return None, "Invalid IP format"
    return {"timestamp": timestamp, "timestamp_text": timestamp.strftime(TIMESTAMP_FORMAT),
            "username": event["username"], "ip": event["ip"], "status": status}, None


def find_bursts(records, group_field, threshold=FAILURE_THRESHOLD, window_minutes=TIME_WINDOW_MINUTES):
    if group_field not in {"ip", "username"}:
        raise ValueError("group_field must be 'ip' or 'username'")
    if threshold < 1 or window_minutes <= 0:
        raise ValueError("threshold and window_minutes must be positive")
    events = defaultdict(list)
    for record in records:
        if record["status"] == "FAILED":
            events[record[group_field]].append(record["timestamp"])
    alerts, window = {}, timedelta(minutes=window_minutes)
    for key, times in events.items():
        times.sort()
        left = highest = 0
        for right, current in enumerate(times):
            while current - times[left] > window:
                left += 1
            highest = max(highest, right - left + 1)
        if highest >= threshold:
            alerts[key] = highest
    return alerts


def build_alerts(records):
    alerts = []
    for field, rule in (("ip", "failed_login_burst_by_ip"), ("username", "failed_login_burst_by_username")):
        for key, count in sorted(find_bursts(records, field).items()):
            related = [r for r in records if r["status"] == "FAILED" and r[field] == key]
            alerts.append({"time": max(r["timestamp"] for r in related).strftime(TIMESTAMP_FORMAT),
                           "ip": key if field == "ip" else "", "user": key if field == "username" else "",
                           "count": count, "rule_name": rule})
    return alerts


def export_alerts(alerts, csv_path=CSV_OUTPUT, json_path=JSON_OUTPUT):
    fields = ["time", "ip", "user", "count", "rule_name"]
    with open(csv_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)


def analyze_file(log_file, log_format="custom", year=None, verbose=True):
    records, invalid, total = [], [], 0
    line_parser = parse_log_line if log_format == "custom" else lambda line: parse_authlog_line(line, year)
    with open(log_file, "r", encoding="utf-8", errors="replace") as file:
        for number, raw in enumerate(file, 1):
            total += 1
            line = raw.strip()
            if not line:
                invalid.append({"line": number, "reason": "Empty line"})
                if verbose:
                    print(f"Reading Line {number}: [empty]\nSkipped: Empty line")
                continue
            record, error = line_parser(line)
            if error:
                invalid.append({"line": number, "reason": error})
                if verbose:
                    print(f"Reading Line {number}: {line}\nSkipped: {error}")
                continue
            records.append(record)
            if verbose:
                print(f"Reading Line {number}: {line}")
                print(f"Parsed: Timestamp={record['timestamp_text']} | Username={record['username']} | IP={record['ip']} | Status={record['status']}")
    return records, invalid, total


def print_summary(records, invalid, total, alerts):
    counts = Counter(r["status"] for r in records)
    ip_counts = Counter(r["ip"] for r in records if r["status"] == "FAILED")
    print("\n========== LOGSENTRY SUMMARY ==========")
    print(f"Total lines:       {total}\nValid records:     {len(records)}\nSkipped lines:     {len(invalid)}")
    print(f"Successful logins: {counts['SUCCESS']}\nFailed logins:     {counts['FAILED']}")
    print("\nTop IPs by failed logins:")
    if ip_counts:
        print(f"{'IP Address':<18} {'Failures':>8}\n{'-' * 28}")
        for ip, count in ip_counts.most_common(TOP_N):
            print(f"{ip:<18} {count:>8}")
    else:
        print("No failed logins found.")
    print(f"\nDetection alerts: {len(alerts)}")
    for alert in alerts:
        print(f"[ALERT] {alert['rule_name']}: {alert['ip'] or alert['user']} ({alert['count']} failures)")
    if not alerts:
        print("No threshold-based alerts.")
    if invalid:
        print("\nSkipped line details:")
        for item in invalid:
            print(f"Line {item['line']}: {item['reason']}")
    print("=======================================")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze custom or Linux SSH auth.log files.")
    parser.add_argument("log_file", nargs="?", help="Input log path")
    parser.add_argument("--format", choices=("custom", "authlog"), default="custom")
    parser.add_argument("--year", type=int, help="Year for auth.log timestamps (default: current year)")
    parser.add_argument("--csv", default=str(CSV_OUTPUT), help="CSV alert output path")
    parser.add_argument("--json", default=str(JSON_OUTPUT), help="JSON alert output path")
    args = parser.parse_args(argv)
    path = Path(args.log_file) if args.log_file else (AUTHLOG_FILE if args.format == "authlog" else LOG_FILE)
    if not path.exists():
        print(f"Error: log file not found: {path}", file=sys.stderr)
        return 1
    if not path.is_file():
        print(f"Error: input path is not a file: {path}", file=sys.stderr)
        return 1
    try:
        if path.stat().st_size == 0:
            print(f"Error: log file is empty: {path}", file=sys.stderr)
            return 1
        records, invalid, total = analyze_file(path, args.format, args.year)
    except PermissionError:
        print(f"Error: permission denied reading {path}. Check file permissions.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: could not read {path}: {exc}", file=sys.stderr)
        return 1
    alerts = build_alerts(records)
    try:
        export_alerts(alerts, args.csv, args.json)
    except PermissionError:
        print("Error: permission denied writing alert exports. Check output permissions.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: could not write alert exports: {exc}", file=sys.stderr)
        return 1
    print_summary(records, invalid, total, alerts)
    print(f"\nCSV alerts saved to: {args.csv}\nJSON alerts saved to: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
