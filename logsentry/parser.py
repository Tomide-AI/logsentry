"""Parse SSH authentication log lines (Linux /var/log/auth.log format)."""
import re
from dataclasses import dataclass
from datetime import datetime

# Example line:
#   Dec  8 10:15:32 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 4444 ssh2
LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<message>.*)$"
)
FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    kind: str  # "failed" or "accepted"
    user: str
    ip: str


def parse_line(line: str, year: int) -> Event | None:
    """Turn one log line into an Event, or None if it is not a login attempt."""
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    message = match.group("message")
    if (found := FAILED_RE.search(message)):
        kind = "failed"
    elif (found := ACCEPTED_RE.search(message)):
        kind = "accepted"
    else:
        return None
    try:
        # Syslog lines have no year, so the caller supplies it.
        when = datetime.strptime(
            f"{year} {match.group('month')} {match.group('day')} {match.group('time')}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None
    return Event(when, kind, found.group("user"), found.group("ip"))


def parse_lines(lines, year: int) -> list[Event]:
    events = [e for e in (parse_line(line, year) for line in lines) if e]
    return sorted(events, key=lambda e: e.timestamp)


def parse_file(path, year: int) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, year)
