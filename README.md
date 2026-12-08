# LogSentry 🛡️

A Python tool that reads SSH authentication logs and flags suspicious login activity: brute-force attacks, slow "low and slow" attacks, possible account compromise, and off-hours logins. It produces a console summary, a CSV file and a colour-coded HTML report, and suggests firewall rules for attacking IP addresses.

Built as a blue-team (defensive security) project to practise log analysis, threat detection and security reporting. It has no dependencies beyond the Python standard library.

## What it detects

| Finding | Severity | How it is detected |
| --- | --- | --- |
| **Possible compromise** | Critical | A successful login that follows many failures from the same IP within a short window |
| **Brute force** | Medium / High | Many failed logins from one IP inside a sliding time window (default: 5 in 10 minutes; High at 4x the threshold) |
| **Slow attack** | Medium | An IP with many failures spread over hours, so no single window trips the brute-force rule |
| **Off-hours login** | Low | A successful login outside normal hours (default: before 06:00 or from 22:00) |

It also reports the top attacking IPs and the most-tried usernames (such as `root`, `admin` and `postgres`).

## Quick start

Requires Python 3.10 or newer.

```
git clone https://github.com/Tomide-AI/logsentry.git
cd logsentry
python -m logsentry.cli sample_logs/auth_sample.log --year 2026
```

Write a CSV and an HTML report too:

```
python -m logsentry.cli sample_logs/auth_sample.log --year 2026 --csv findings.csv --html report.html
```

To analyse a real server log (on a Linux machine you own or administer):

```
python -m logsentry.cli /var/log/auth.log --year 2026
```

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--year` | current year | Syslog lines carry no year, so supply it |
| `--threshold` | 5 | Failed logins that count as a brute-force attack |
| `--window` | 10 | Time window in minutes |
| `--slow-threshold` | 8 | Total failures that count as a slow attack |
| `--day-start` / `--day-end` | 6 / 22 | Normal login hours |
| `--csv FILE` | | Also write findings to a CSV file |
| `--html FILE` | | Also write an HTML report |

## Example output

![LogSentry HTML report](docs/report-screenshot.png)

Run on the included sample log (see `docs/sample_output.txt` and `docs/sample_report.html`):

```
Findings: 5
  [CRITICAL] Possible compromise: 203.0.113.99 (deploy) - Login succeeded as 'deploy' right after 12 failures from the same IP
  [HIGH    ] Brute force: 203.0.113.45 (admin, oracle, postgres, root, test...) - 60 failed logins within 10 min; 7 different usernames tried
  [MEDIUM  ] Slow attack: 198.51.100.23 (admin) - 8 failed logins spread over 2.3 hours
  [MEDIUM  ] Brute force: 203.0.113.99 (deploy) - 12 failed logins within 10 min; 1 different usernames tried
  [LOW     ] Off-hours login: 192.168.1.25 (amaka) - Successful login at 03:12, outside 06:00-22:00

Suggested firewall rules (review carefully before running):
  sudo ufw deny from 203.0.113.99
  sudo ufw deny from 203.0.113.45
  sudo ufw deny from 198.51.100.23
```

## Sample data

`sample_logs/generate_sample.py` creates a realistic **fake** log containing normal staff logins, a user who mistyped a password twice (correctly *not* flagged), a brute-force attack, a compromise, a slow attack and a night-time login. It uses only the IP ranges reserved for documentation (`203.0.113.0/24`, `198.51.100.0/24`), so no real addresses appear anywhere in this repository.

## How it works

1. **Parse** (`parser.py`): regular expressions turn `sshd` log lines into `Event` objects and ignore everything else.
2. **Detect** (`detector.py`): each rule is its own function. Brute-force detection uses a two-pointer sliding-window scan, so it runs in linear time per IP.
3. **Report** (`report.py`): text, CSV and HTML output. Log content is untrusted input, so everything placed in the HTML report is escaped to prevent script injection.
4. **CLI** (`cli.py`): ties it together with `argparse`.

## Safety design

- Firewall rules are only *suggested*, never run, and addresses on local networks (`10.x`, `172.16-31.x`, `192.168.x`) are never suggested, to avoid locking out your own staff.
- Log data is escaped before being written to HTML.
- Only analyse logs from systems you own or are authorised to administer.

## Running the tests

```
pip install -r requirements.txt
python -m pytest
```

21 tests cover parsing, every detection rule (including the edge cases below), the report output and a full end-to-end run.

## Limitations and future work

- Only the Linux OpenSSH `auth.log` format is supported. Windows event logs and web-server logs would be natural additions.
- Detection is rule-based with fixed thresholds. Tuning is needed for busy servers, and a distributed attack using many IPs, each with only a few attempts, would not be caught.
- IPv6 addresses are parsed but not tested thoroughly.
- Ideas: GeoIP lookup of attacking IPs, live log tailing, email alerts, and a Fail2ban-style auto-ban mode.

## What I learned

- How SSH attacks appear in authentication logs, and why attackers target usernames like `root`, `admin` and `postgres`.
- Sliding-window algorithms for rate-based detection, and why fixed windows miss slow attacks.
- Why detection rules need both thresholds and context, such as a success *after* failures being far more serious than failures alone.
- Treating log data as untrusted input (escaping HTML output).

## Author

Ayotomide Oluwatobi — [github.com/Tomide-AI](https://github.com/Tomide-AI)
