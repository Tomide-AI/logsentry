"""Detection rules: brute force, success after failures, off-hours logins."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .parser import Event


@dataclass(frozen=True)
class Finding:
    kind: str
    severity: str  # Low, Medium, High, Critical
    ip: str
    user: str
    count: int
    first_seen: datetime
    last_seen: datetime
    detail: str


def _failed_by_ip(events):
    groups = defaultdict(list)
    for event in events:
        if event.kind == "failed":
            groups[event.ip].append(event)
    return groups


def _peak_in_window(times: list[datetime], window: timedelta) -> int:
    """Largest number of attempts inside any sliding window (two-pointer scan)."""
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def find_brute_force(events, threshold=5, window_minutes=10) -> list[Finding]:
    """Flag IPs with `threshold`+ failed logins inside one time window."""
    window = timedelta(minutes=window_minutes)
    findings = []
    for ip, failures in _failed_by_ip(events).items():
        times = [e.timestamp for e in failures]
        peak = _peak_in_window(times, window)
        if peak < threshold:
            continue
        users = sorted({e.user for e in failures})
        severity = "High" if peak >= threshold * 4 else "Medium"
        findings.append(Finding(
            "Brute force", severity, ip, ", ".join(users[:5]) + ("..." if len(users) > 5 else ""),
            len(failures), times[0], times[-1],
            f"{peak} failed logins within {window_minutes} min; {len(users)} different usernames tried",
        ))
    return findings


def find_success_after_failures(events, threshold=5, window_minutes=10) -> list[Finding]:
    """Flag a successful login that follows many failures from the same IP (possible compromise)."""
    window = timedelta(minutes=window_minutes)
    failures_by_ip = _failed_by_ip(events)
    findings = []
    for event in events:
        if event.kind != "accepted":
            continue
        recent = [
            f for f in failures_by_ip.get(event.ip, [])
            if timedelta(0) <= event.timestamp - f.timestamp <= window
        ]
        if len(recent) >= threshold:
            findings.append(Finding(
                "Possible compromise", "Critical", event.ip, event.user, len(recent),
                recent[0].timestamp, event.timestamp,
                f"Login succeeded as '{event.user}' right after {len(recent)} failures from the same IP",
            ))
    return findings


def find_slow_attacks(events, min_total=8, skip_ips=frozenset()) -> list[Finding]:
    """Flag 'low and slow' attackers: many failures spread over time, so no single window trips the alarm."""
    findings = []
    for ip, failures in _failed_by_ip(events).items():
        if ip in skip_ips or len(failures) < min_total:
            continue
        times = [e.timestamp for e in failures]
        users = sorted({e.user for e in failures})
        findings.append(Finding(
            "Slow attack", "Medium", ip, ", ".join(users[:5]) + ("..." if len(users) > 5 else ""),
            len(failures), times[0], times[-1],
            f"{len(failures)} failed logins spread over {(times[-1] - times[0]).total_seconds() / 3600:.1f} hours",
        ))
    return findings


def find_off_hours_logins(events, day_start=6, day_end=22) -> list[Finding]:
    """Flag successful logins outside normal hours (default: before 06:00 or from 22:00)."""
    return [
        Finding("Off-hours login", "Low", e.ip, e.user, 1, e.timestamp, e.timestamp,
                f"Successful login at {e.timestamp:%H:%M}, outside {day_start:02d}:00-{day_end:02d}:00")
        for e in events
        if e.kind == "accepted" and not (day_start <= e.timestamp.hour < day_end)
    ]


def top_usernames(events, limit=5) -> list[tuple[str, int]]:
    return Counter(e.user for e in events if e.kind == "failed").most_common(limit)


def top_ips(events, limit=5) -> list[tuple[str, int]]:
    return Counter(e.ip for e in events if e.kind == "failed").most_common(limit)


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def analyze(events, threshold=5, window_minutes=10, day_start=6, day_end=22, slow_threshold=8) -> list[Finding]:
    brute = find_brute_force(events, threshold, window_minutes)
    findings = (
        brute
        + find_success_after_failures(events, threshold, window_minutes)
        + find_slow_attacks(events, slow_threshold, skip_ips={f.ip for f in brute})
        + find_off_hours_logins(events, day_start, day_end)
    )
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
