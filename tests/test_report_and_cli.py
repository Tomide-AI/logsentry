import csv
from datetime import datetime

from logsentry.cli import main
from logsentry.detector import Finding
from logsentry.report import blocklist_suggestions, to_html

NOW = datetime(2026, 12, 8, 12, 0, 0)


def finding(ip, kind="Brute force", user="root"):
    return Finding(kind, "High", ip, user, 10, NOW, NOW, "detail")


def test_blocklist_skips_private_addresses():
    rules = blocklist_suggestions([finding("203.0.113.5"), finding("192.168.1.9"), finding("10.0.0.4")])
    assert rules == ["sudo ufw deny from 203.0.113.5"]


def test_blocklist_has_no_duplicates():
    assert len(blocklist_suggestions([finding("203.0.113.5"), finding("203.0.113.5")])) == 1


def test_html_escapes_untrusted_log_content(tmp_path):
    out = tmp_path / "r.html"
    to_html([], [finding("203.0.113.5", user="<script>alert(1)</script>")], out)
    text = out.read_text()
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text


def test_full_run_on_sample_log(tmp_path, capsys):
    csv_path, html_path = tmp_path / "f.csv", tmp_path / "r.html"
    code = main(["sample_logs/auth_sample.log", "--year", "2026", "--csv", str(csv_path), "--html", str(html_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "203.0.113.45" in out            # the brute-forcer
    assert "Possible compromise" in out     # the successful login after failures
    assert "Slow attack" in out             # the low-and-slow attacker
    assert "sudo ufw deny from 203.0.113.45" in out
    assert "192.168.1.12" in out and "sudo ufw deny from 192.168" not in out  # typo user listed, never blocked
    rows = list(csv.DictReader(open(csv_path)))
    assert {r["type"] for r in rows} == {"Brute force", "Possible compromise", "Slow attack", "Off-hours login"}
    assert html_path.read_text().startswith("<!DOCTYPE html>")


def test_missing_file(capsys):
    assert main(["nope.log"]) == 1
