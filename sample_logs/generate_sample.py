"""Create a realistic FAKE auth log for testing. Uses reserved documentation IP ranges only."""
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

rng = random.Random(42)  # fixed seed: same file every time
BASE = datetime(2026, 12, 8, 0, 0, 0)
lines = []  # (timestamp, message)


def add(when, message):
    lines.append((when, f"sshd[{rng.randint(1000, 9999)}]: {message}"))


# 1) Normal activity: staff logging in from the office network during the day
for hour in (8, 9, 11, 13, 15, 17):
    when = BASE + timedelta(hours=hour, minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
    user = rng.choice(["tomide", "deploy", "amaka"])
    add(when, f"Accepted password for {user} from 192.168.1.{rng.randint(10, 40)} port {rng.randint(40000, 60000)} ssh2")

# 2) A typo or two from a normal user (should NOT be flagged)
when = BASE + timedelta(hours=9, minutes=30)
for i in range(2):
    add(when + timedelta(seconds=10 * i), f"Failed password for tomide from 192.168.1.12 port {rng.randint(40000, 60000)} ssh2")

# 3) Brute force: 60 attempts in about 5 minutes against common usernames
start = BASE + timedelta(hours=2, minutes=14)
for i in range(60):
    user = rng.choice(["root", "admin", "test", "oracle", "ubuntu", "postgres", "user"])
    prefix = "" if user == "root" else "invalid user "
    add(start + timedelta(seconds=i * 5), f"Failed password for {prefix}{user} from 203.0.113.45 port {rng.randint(40000, 60000)} ssh2")

# 4) Compromise: failures, then a successful login as 'deploy'
start = BASE + timedelta(hours=14, minutes=2)
for i in range(12):
    add(start + timedelta(seconds=i * 8), f"Failed password for deploy from 203.0.113.99 port {rng.randint(40000, 60000)} ssh2")
add(start + timedelta(seconds=12 * 8 + 5), f"Accepted password for deploy from 203.0.113.99 port {rng.randint(40000, 60000)} ssh2")

# 5) Slow attack: one attempt every 20 minutes (a known weakness of window-based detection)
for i in range(8):
    add(BASE + timedelta(hours=1, minutes=20 * i), f"Failed password for invalid user admin from 198.51.100.23 port {rng.randint(40000, 60000)} ssh2")

# 6) Off-hours login at 03:12 from the office network
add(BASE + timedelta(hours=3, minutes=12), "Accepted password for amaka from 192.168.1.25 port 51234 ssh2")

# Noise the parser must ignore
add(BASE + timedelta(hours=10), "Connection closed by 192.168.1.12 port 40222 [preauth]")

lines.sort(key=lambda item: item[0])
out = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("auth_sample.log"))
with open(out, "w", encoding="utf-8") as handle:
    for when, message in lines:
        handle.write(f"{when:%b} {when.day:>2} {when:%H:%M:%S} server {message}\n")
print(f"Wrote {len(lines)} lines to {out}")
