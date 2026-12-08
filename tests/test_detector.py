from datetime import datetime, timedelta

from logsentry.detector import (
    analyze, find_brute_force, find_off_hours_logins, find_slow_attacks,
    find_success_after_failures, top_usernames,
)
from logsentry.parser import Event

T0 = datetime(2026, 12, 8, 12, 0, 0)


def failures(ip, count, gap_seconds, user="root", start=T0):
    return [Event(start + timedelta(seconds=i * gap_seconds), "failed", user, ip) for i in range(count)]


def test_brute_force_flagged_at_threshold():
    found = find_brute_force(failures("203.0.113.1", 5, 10), threshold=5, window_minutes=10)
    assert len(found) == 1 and found[0].ip == "203.0.113.1"


def test_below_threshold_not_flagged():
    assert find_brute_force(failures("203.0.113.1", 4, 10), threshold=5, window_minutes=10) == []


def test_attempts_spread_beyond_window_not_flagged():
    # 6 attempts, but 20 minutes apart: never 5 inside any 10-minute window
    assert find_brute_force(failures("203.0.113.1", 6, 1200), threshold=5, window_minutes=10) == []


def test_heavy_attack_is_high_severity():
    assert find_brute_force(failures("203.0.113.1", 40, 5), threshold=5)[0].severity == "High"


def test_each_ip_is_counted_separately():
    events = failures("203.0.113.1", 3, 10) + failures("203.0.113.2", 3, 10)
    assert find_brute_force(sorted(events, key=lambda e: e.timestamp), threshold=5) == []


def test_success_after_failures_is_critical():
    events = failures("203.0.113.9", 6, 5, user="deploy")
    events.append(Event(T0 + timedelta(seconds=40), "accepted", "deploy", "203.0.113.9"))
    found = find_success_after_failures(events, threshold=5)
    assert len(found) == 1 and found[0].severity == "Critical"


def test_normal_login_is_not_a_compromise():
    events = [Event(T0, "accepted", "tomide", "192.168.1.5")]
    assert find_success_after_failures(events) == []


def test_slow_attack_detected_but_not_if_already_flagged():
    events = failures("198.51.100.7", 8, 1200)
    assert len(find_slow_attacks(events, min_total=8)) == 1
    assert find_slow_attacks(events, min_total=8, skip_ips={"198.51.100.7"}) == []


def test_off_hours_login():
    night = Event(datetime(2026, 12, 8, 3, 12), "accepted", "amaka", "192.168.1.25")
    day = Event(datetime(2026, 12, 8, 14, 0), "accepted", "amaka", "192.168.1.25")
    assert len(find_off_hours_logins([night, day])) == 1


def test_top_usernames():
    events = failures("1.1.1.1", 3, 1, user="admin") + failures("1.1.1.1", 1, 1, user="root")
    assert top_usernames(events)[0] == ("admin", 3)


def test_results_sorted_most_severe_first():
    events = failures("203.0.113.9", 6, 5, user="deploy")
    events.append(Event(T0 + timedelta(seconds=40), "accepted", "deploy", "203.0.113.9"))
    events.append(Event(datetime(2026, 12, 8, 3, 0), "accepted", "amaka", "192.168.1.25"))
    severities = [f.severity for f in analyze(sorted(events, key=lambda e: e.timestamp))]
    assert severities[0] == "Critical" and severities[-1] == "Low"
