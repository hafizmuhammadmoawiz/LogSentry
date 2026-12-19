from datetime import datetime, timedelta

from logsentry import find_bursts, parse_log_line


def make_record(timestamp, username="test_user", ip="192.168.1.10", status="FAILED"):
    return {
        "timestamp": datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S"),
        "timestamp_text": timestamp,
        "username": username,
        "ip": ip,
        "status": status,
    }


def test_five_failures_within_two_minutes_are_flagged():
    start = datetime(2026, 12, 11, 9, 0, 0)
    records = [
        {"timestamp": start + timedelta(seconds=second), "username": "test_user",
         "ip": "192.168.1.10", "status": "FAILED"}
        for second in (0, 15, 30, 45, 60)
    ]
    assert find_bursts(records, "ip", threshold=5, window_minutes=2) == {
        "192.168.1.10": 5
    }


def test_five_failures_spread_over_one_hour_are_not_flagged():
    records = [
        make_record(f"2026-12-11 09:{minute:02d}:00")
        for minute in (0, 15, 30, 45, 59)
    ]
    assert find_bursts(records, "ip", threshold=5, window_minutes=2) == {}


def test_successful_logins_are_not_counted_as_failures():
    records = [
        make_record(f"2026-12-11 09:00:{second:02d}", status="SUCCESS")
        for second in (0, 10, 20, 30, 40, 50)
    ]
    assert find_bursts(records, "ip", threshold=5, window_minutes=2) == {}


def test_username_burst_can_be_checked_too():
    start = datetime(2026, 12, 11, 9, 0, 0)
    records = [
        {"timestamp": start + timedelta(seconds=second), "username": "alice",
         "ip": "192.168.1.10", "status": "FAILED"}
        for second in (0, 15, 30, 45, 60)
    ]
    assert find_bursts(records, "username", threshold=5, window_minutes=2) == {
        "alice": 5
    }


def test_malformed_line_is_skipped_with_reason():
    record, error = parse_log_line(
        "2026-12-11 09:00:00 username= ip=192.168.1.10 status=FAILED"
    )
    assert record is None
    assert error == "Missing username"


def test_burst_must_reach_configured_threshold():
    records = [
        make_record(f"2026-12-11 09:00:{second:02d}")
        for second in (0, 15, 30, 45)
    ]
    assert find_bursts(records, "ip", threshold=5, window_minutes=2) == {}

# Week 3 tests
import csv
import json
from logsentry import analyze_file, build_alerts, export_alerts, parse_authlog_line


def test_authlog_failed_password_parses():
    record, error = parse_authlog_line(
        "Dec 19 10:00:00 kali sshd[2101]: Failed password for alice from 192.0.2.10 port 2200 ssh2",
        year=2026,
    )
    assert error is None
    assert (record["username"], record["ip"], record["status"]) == ("alice", "192.0.2.10", "FAILED")


def test_authlog_invalid_user_password_parses():
    record, error = parse_authlog_line(
        "Dec 19 10:00:00 kali sshd[2101]: Failed password for invalid user guest from 192.0.2.10 port 2200 ssh2",
        year=2026,
    )
    assert error is None and record["username"] == "guest"


def test_authlog_success_parses():
    record, error = parse_authlog_line(
        "Dec 19 10:03:00 kali sshd[2107]: Accepted password for demo_user from 198.51.100.25 port 2210 ssh2",
        year=2026,
    )
    assert error is None and record["status"] == "SUCCESS"


def test_authlog_unrelated_event_is_skipped():
    record, error = parse_authlog_line(
        "Dec 19 10:05:00 kali systemd-logind[900]: New session 42 of user demo_user.", year=2026
    )
    assert record is None and error == "Unrecognized auth.log line"


def test_empty_file_analysis_is_safe(tmp_path):
    path = tmp_path / "empty.log"
    path.write_text("", encoding="utf-8")
    records, invalid, total = analyze_file(path, verbose=False)
    assert records == [] and invalid == [] and total == 0


def test_alerts_export_to_csv_and_json(tmp_path):
    start = datetime(2026, 12, 11, 9, 0, 0)
    records = [
        {"timestamp": start + timedelta(seconds=s), "username": "test_user",
         "ip": "192.0.2.10", "status": "FAILED"}
        for s in (0, 15, 30, 45, 60)
    ]
    alerts = build_alerts(records)
    csv_path, json_path = tmp_path / "alerts.csv", tmp_path / "alerts.json"
    export_alerts(alerts, csv_path, json_path)
    with csv_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert rows[0]["ip"] == "192.0.2.10"
    assert data[0]["rule_name"] == "failed_login_burst_by_ip"
