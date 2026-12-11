import re
import ipaddress
from datetime import datetime
from collections import Counter

# Expected format:
# YYYY-MM-DD HH:MM:SS username=NAME ip=IP_ADDRESS status=SUCCESS/FAILED
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+ \S+) "
    r"username=(?P<username>\S*) "
    r"ip=(?P<ip>\S+) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

# Test the regular expression on one sample line before reading the file.
test_line = (
    "2026-12-11 10:30:00 username=john_482 "
    "ip=192.168.1.10 status=SUCCESS"
)
test_match = LOG_PATTERN.fullmatch(test_line)
if test_match:
    print("Single-line regex test: PASSED")
    print(f"Extracted fields: {test_match.groupdict()}")
else:
    print("Single-line regex test: FAILED")

TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

LOG_FILE = "sample_auth.log"
SUSPICIOUS_ATTEMPT_THRESHOLD = 10

parsed_records = []
invalid_records = []
total_records = 0


def get_invalid_reason(line):
    """Return a clear reason when a log entry does not match the expected format."""
    if not line:
        return "Incorrect log structure"
    if not any(field in line for field in ("username=", "ip=", "status=")):
        return "Incorrect log structure"

    # Check timestamp first, including malformed/missing timestamps.
    timestamp_match = re.match(r"^(\S+ \S+)", line)
    if timestamp_match:
        timestamp_text = timestamp_match.group(1)
        try:
            datetime.strptime(timestamp_text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return "Invalid timestamp"
    elif not TIMESTAMP_PATTERN.match(line[:19]):
        return "Invalid timestamp"

    username_match = re.search(r"(?:^|\s)username=(\S*)", line)
    if username_match and username_match.group(1) == "":
        return "Missing username"
    if not username_match:
        return "Incorrect log structure"

    ip_match = re.search(r"(?:^|\s)ip=(\S+)", line)
    if ip_match:
        try:
            ipaddress.IPv4Address(ip_match.group(1))
        except ipaddress.AddressValueError:
            return "Invalid IP format"
    else:
        return "Incorrect log structure"

    if not re.search(r"(?:^|\s)status=(SUCCESS|FAILED)$", line):
        if re.search(r"(?:^|\s)status=", line):
            return "Incorrect log structure"
        return "Missing status"

    return "Incorrect log structure"


try:
    with open(LOG_FILE, "r", encoding="utf-8") as log_file:
        for line_number, raw_line in enumerate(log_file, start=1):
            total_records += 1
            line = raw_line.strip()

            print(f"\nReading Line {line_number}: {line}")

            match = LOG_PATTERN.fullmatch(line)
            if not match:
                reason = get_invalid_reason(line)
                invalid_records.append({"line": line_number, "reason": reason})
                print(f"Skipped: {reason}")
                continue

            data = match.groupdict()
            timestamp_text = data["timestamp"]
            username = data["username"]
            ip_text = data["ip"]
            status = data["status"]

            # Validate each extracted field before accepting the record.
            try:
                datetime.strptime(timestamp_text, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                reason = "Invalid timestamp"
            else:
                if not username:
                    reason = "Missing username"
                else:
                    try:
                        ipaddress.IPv4Address(ip_text)
                    except ipaddress.AddressValueError:
                        reason = "Invalid IP format"
                    else:
                        reason = None

            if reason:
                invalid_records.append({"line": line_number, "reason": reason})
                print(f"Skipped: {reason}")
                continue

            record = {
                "timestamp": timestamp_text,
                "username": username,
                "ip": ip_text,
                "status": status
            }
            parsed_records.append(record)
            print(
                f"Parsed: Timestamp={timestamp_text} | Username={username} | "
                f"IP={ip_text} | Status={status}"
            )

except FileNotFoundError:
    print(f"Error: {LOG_FILE} was not found. Keep it in the same folder as logsentry.py.")
    raise SystemExit(1)

# Generate the final report after every line has been processed.
status_counts = Counter(record["status"] for record in parsed_records)
ip_counts = Counter(record["ip"] for record in parsed_records)
username_count = len({record["username"] for record in parsed_records})
suspicious_ips = {
    ip: attempts for ip, attempts in ip_counts.items()
    if attempts > SUSPICIOUS_ATTEMPT_THRESHOLD
}

print("\n========== LOGSENTRY REPORT ==========")
print(f"\nTotal Records:       {total_records}")
print(f"Valid Records:       {len(parsed_records)}")
print(f"Invalid Records:      {len(invalid_records)}")
print(f"\nSuccessful Logins:   {status_counts['SUCCESS']}")
print(f"Failed Logins:       {status_counts['FAILED']}")
print(f"\nUnique IP Addresses: {len(ip_counts)}")
print(f"Unique Usernames:    {username_count}")
print("\nSuspicious IPs:")
if suspicious_ips:
    for ip, attempts in sorted(suspicious_ips.items()):
        print(f"{ip} - {attempts} attempts")
else:
    print("None detected")

print("\n=====================================")
print(f"\nINVALID RECORDS: {len(invalid_records)}\n")
for item in invalid_records:
    print(f"Line {item['line']}: {item['reason']}")
