from logsentry.parser import parse_line, parse_lines

FAILED = "Dec  8 10:15:32 server sshd[1234]: Failed password for root from 203.0.113.5 port 4444 ssh2"
INVALID = "Dec  8 10:15:33 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 4444 ssh2"
ACCEPTED = "Dec 18 08:01:02 server sshd[99]: Accepted publickey for tomide from 192.168.1.10 port 5555 ssh2"


def test_failed_login():
    e = parse_line(FAILED, 2026)
    assert (e.kind, e.user, e.ip) == ("failed", "root", "203.0.113.5")
    assert (e.timestamp.month, e.timestamp.day, e.timestamp.hour) == (12, 8, 10)


def test_invalid_user_is_parsed_as_the_real_username():
    assert parse_line(INVALID, 2026).user == "admin"


def test_accepted_login_two_digit_day():
    e = parse_line(ACCEPTED, 2026)
    assert (e.kind, e.user, e.timestamp.day) == ("accepted", "tomide", 18)


def test_unrelated_lines_are_ignored():
    assert parse_line("Dec  8 10:00:00 server sshd[1]: Connection closed by 1.2.3.4 port 5 [preauth]", 2026) is None
    assert parse_line("Dec  8 10:00:00 server cron[1]: job started", 2026) is None
    assert parse_line("total garbage", 2026) is None
    assert parse_line("", 2026) is None


def test_events_are_sorted_by_time():
    events = parse_lines([ACCEPTED, FAILED], 2026)
    assert events[0].timestamp < events[1].timestamp
