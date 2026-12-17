"""LogSentry: authentication log analysis and simple brute-force detection."""

import argparse
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# -------------------- CONFIGURATION --------------------
LOG_FILE = Path(__file__).with_name("sample_auth.log")
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
TOP_N = 5
# -------------------------------------------------------

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+ \S+) "
    r"username=(?P<username>\S*) "
    r"ip=(?P<ip>\S+) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def get_invalid_reason(line):
    """Return a readable reason for a malformed log line."""
    if not line or not any(field in line for field in ("username=", "ip=", "status=")):
        return "Incorrect log structure"

    timestamp_match = re.match(r"^(\S+ \S+)", line)
    if not timestamp_match:
        return "Invalid timestamp"
    try:
        datetime.strptime(timestamp_match.group(1), TIMESTAMP_FORMAT)
    except ValueError:
        return "Invalid timestamp"

    username_match = re.search(r"(?:^|\s)username=(\S*)", line)
    if username_match and not username_match.group(1):
        return "Missing username"
    if not username_match:
        return "Incorrect log structure"

    ip_match = re.search(r"(?:^|\s)ip=(\S+)", line)
    if not ip_match:
        return "Incorrect log structure"
    try:
        ipaddress.IPv4Address(ip_match.group(1))
    except ipaddress.AddressValueError:
        return "Invalid IP format"

    if not re.search(r"(?:^|\s)status=(SUCCESS|FAILED)$", line):
        if "status=" not in line:
            return "Missing status"
        return "Incorrect log structure"
    return "Incorrect log structure"


def parse_log_line(line):
    """Parse one line. Return (record, None) or (None, invalid_reason)."""
    match = LOG_PATTERN.fullmatch(line.strip())
    if not match:
        return None, get_invalid_reason(line.strip())

    data = match.groupdict()
    try:
        timestamp = datetime.strptime(data["timestamp"], TIMESTAMP_FORMAT)
    except ValueError:
        return None, "Invalid timestamp"
    if not data["username"]:
        return None, "Missing username"
    try:
        ipaddress.IPv4Address(data["ip"])
    except ipaddress.AddressValueError:
        return None, "Invalid IP format"

    return {
        "timestamp": timestamp,
        "timestamp_text": data["timestamp"],
        "username": data["username"],
        "ip": data["ip"],
        "status": data["status"],
    }, None


def find_bursts(records, group_field, threshold=FAILURE_THRESHOLD,
                window_minutes=TIME_WINDOW_MINUTES):
    """Find keys with at least threshold failures inside any time window.

    Returns {key: highest_failure_count_seen_in_a_window}.
    """
    window = timedelta(minutes=window_minutes)
    events_by_key = defaultdict(list)
    for record in records:
        if record["status"] == "FAILED":
            events_by_key[record[group_field]].append(record["timestamp"])

    alerts = {}
    for key, times in events_by_key.items():
        times.sort()
        left = 0
        highest_count = 0
        for right, current_time in enumerate(times):
            while current_time - times[left] > window:
                left += 1
            count_in_window = right - left + 1
            highest_count = max(highest_count, count_in_window)
        if highest_count >= threshold:
            alerts[key] = highest_count
    return alerts


def analyze_file(log_file):
    """Read a log file and return parsed records, invalid rows and total lines."""
    records = []
    invalid_records = []
    total_records = 0

    with open(log_file, "r", encoding="utf-8") as file:
        for line_number, raw_line in enumerate(file, start=1):
            total_records += 1
            line = raw_line.strip()
            print(f"\nReading Line {line_number}: {line}")
            record, error = parse_log_line(line)
            if error:
                invalid_records.append({"line": line_number, "reason": error})
                print(f"Skipped: {error}")
                continue
            records.append(record)
            print(
                f"Parsed: Timestamp={record['timestamp_text']} | "
                f"Username={record['username']} | IP={record['ip']} | "
                f"Status={record['status']}"
            )
    return records, invalid_records, total_records


def print_report(records, invalid_records, total_records):
    """Print the Week 1 summary and the new Week 2 detection summary."""
    status_counts = Counter(record["status"] for record in records)
    all_ip_counts = Counter(record["ip"] for record in records)
    failed_records = [record for record in records if record["status"] == "FAILED"]
    failed_ip_counts = Counter(record["ip"] for record in failed_records)
    failed_user_counts = Counter(record["username"] for record in failed_records)

    # Week 1 report: retain the original total-attempt repeated-IP summary.
    repeated_ips = {
        ip: count for ip, count in all_ip_counts.items() if count > 10
    }

    print("\n========== LOGSENTRY WEEK 1 REPORT ==========")
    print(f"\nTotal Records:       {total_records}")
    print(f"Valid Records:       {len(records)}")
    print(f"Invalid Records:     {len(invalid_records)}")
    print(f"\nSuccessful Logins:   {status_counts['SUCCESS']}")
    print(f"Failed Logins:       {status_counts['FAILED']}")
    print(f"\nUnique IP Addresses: {len(all_ip_counts)}")
    print(f"Unique Usernames:    {len({r['username'] for r in records})}")
    print("\nRepeated IPs (all login attempts):")
    if repeated_ips:
        for ip, count in sorted(repeated_ips.items()):
            print(f"{ip} - {count} attempts")
    else:
        print("None detected")

    print("\nINVALID RECORDS:")
    if invalid_records:
        for item in invalid_records:
            print(f"Line {item['line']}: {item['reason']}")
    else:
        print("None")

    print("\n========== LOGSENTRY WEEK 2 REPORT ==========")
    print("\nTop 5 IPs by failed logins:")
    for ip, count in failed_ip_counts.most_common(TOP_N):
        print(f"{ip} - {count} failures")
    if not failed_ip_counts:
        print("No failed logins")

    print("\nTop 5 usernames by failed logins:")
    for username, count in failed_user_counts.most_common(TOP_N):
        print(f"{username} - {count} failures")
    if not failed_user_counts:
        print("No failed logins")

    ip_alerts = find_bursts(records, "ip")
    user_alerts = find_bursts(records, "username")
    print(
        f"\nDetection rule: {FAILURE_THRESHOLD} or more failures "
        f"within {TIME_WINDOW_MINUTES} minute(s)."
    )
    print("\nBrute-force alerts by IP:")
    if ip_alerts:
        for ip, count in sorted(ip_alerts.items()):
            print(f"[ALERT] {ip} - {count} failures within the time window")
    else:
        print("No IP-based bursts detected")

    print("\nRepeated failures by username:")
    if user_alerts:
        for username, count in sorted(user_alerts.items()):
            print(f"[ALERT] {username} - {count} failures within the time window")
    else:
        print("No username-based bursts detected")
    print("\n============================================")


def main():
    parser = argparse.ArgumentParser(description="Analyze authentication logs with LogSentry.")
    parser.add_argument("log_file", nargs="?", default=str(LOG_FILE),
                        help="Path to the authentication log file")
    args = parser.parse_args()

    test_line = (
        "2026-12-11 10:30:00 username=john_482 "
        "ip=192.168.1.10 status=SUCCESS"
    )
    test_record, test_error = parse_log_line(test_line)
    print("Single-line regex test: " + ("PASSED" if test_record and not test_error else "FAILED"))

    try:
        records, invalid_records, total_records = analyze_file(args.log_file)
    except FileNotFoundError:
        print(f"Error: {args.log_file} was not found. Keep the log file beside logsentry.py or provide its path.")
        raise SystemExit(1)
    print_report(records, invalid_records, total_records)


if __name__ == "__main__":
    main()
