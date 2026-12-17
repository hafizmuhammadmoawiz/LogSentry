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
