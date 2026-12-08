"""Turn findings into a text summary, CSV file, HTML report and blocklist suggestions."""
import csv
import html
import ipaddress

from .detector import top_ips, top_usernames


# Local networks: these are usually your own staff or servers, so we never suggest blocking them.
LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def _is_local(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return address.is_loopback or address.is_link_local or any(address in net for net in LOCAL_NETWORKS)


def blocklist_suggestions(findings) -> list[str]:
    """Suggest firewall rules for attacking IPs. Private addresses are never suggested."""
    ips = []
    for f in findings:
        if f.kind in ("Brute force", "Possible compromise", "Slow attack") and f.ip not in ips:
            try:
                if _is_local(f.ip):
                    continue
            except ValueError:
                continue
            ips.append(f.ip)
    return [f"sudo ufw deny from {ip}" for ip in ips]


def to_text(events, findings) -> str:
    failed = sum(e.kind == "failed" for e in events)
    accepted = sum(e.kind == "accepted" for e in events)
    lines = [
        "LogSentry report",
        "=" * 40,
        f"Login events analysed : {len(events)}",
        f"Failed logins         : {failed}",
        f"Successful logins     : {accepted}",
        f"Unique source IPs     : {len({e.ip for e in events})}",
        "",
        "Top attacking IPs (failed logins):",
        *[f"  {ip:<18} {n}" for ip, n in top_ips(events)],
        "",
        "Most-tried usernames:",
        *[f"  {user:<18} {n}" for user, n in top_usernames(events)],
        "",
        f"Findings: {len(findings)}",
    ]
    for f in findings:
        lines.append(f"  [{f.severity.upper():<8}] {f.kind}: {f.ip} ({f.user}) - {f.detail}")
    rules = blocklist_suggestions(findings)
    if rules:
        lines += ["", "Suggested firewall rules (review carefully before running):", *[f"  {r}" for r in rules]]
    return "\n".join(lines)


def to_csv(findings, path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["severity", "type", "ip", "user", "count", "first_seen", "last_seen", "detail"])
        for f in findings:
            writer.writerow([f.severity, f.kind, f.ip, f.user, f.count, f.first_seen, f.last_seen, f.detail])


def to_html(events, findings, path) -> None:
    e = html.escape  # log data is untrusted, so always escape it
    failed = sum(x.kind == "failed" for x in events)
    rows = "\n".join(
        f"<tr class='{e(f.severity.lower())}'><td>{e(f.severity)}</td><td>{e(f.kind)}</td>"
        f"<td>{e(f.ip)}</td><td>{e(f.user)}</td><td>{f.count}</td>"
        f"<td>{f.first_seen:%Y-%m-%d %H:%M:%S}</td><td>{e(f.detail)}</td></tr>"
        for f in findings
    )
    ip_rows = "".join(f"<tr><td>{e(ip)}</td><td>{n}</td></tr>" for ip, n in top_ips(events))
    user_rows = "".join(f"<tr><td>{e(u)}</td><td>{n}</td></tr>" for u, n in top_usernames(events))
    rules = "".join(f"<li><code>{e(r)}</code></li>" for r in blocklist_suggestions(findings))
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>LogSentry report</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;margin:2rem auto;max-width:1000px;color:#1f2937;padding:0 1rem}}
h1{{margin-bottom:0}} .sub{{color:#6b7280;margin-top:.25rem}}
.cards{{display:flex;gap:1rem;margin:1.5rem 0;flex-wrap:wrap}}
.card{{background:#f3f4f6;border-radius:8px;padding:1rem 1.5rem}} .card b{{display:block;font-size:1.6rem}}
table{{border-collapse:collapse;width:100%;margin-bottom:2rem}}
th,td{{text-align:left;padding:.5rem .75rem;border-bottom:1px solid #e5e7eb;font-size:.9rem}}
th{{background:#111827;color:#fff}}
tr.critical td:first-child{{background:#fecaca;font-weight:700}} tr.high td:first-child{{background:#fed7aa;font-weight:700}}
tr.medium td:first-child{{background:#fef08a}} tr.low td:first-child{{background:#bbf7d0}}
.two{{display:flex;gap:2rem;flex-wrap:wrap}} .two>div{{flex:1;min-width:260px}}
</style></head><body>
<h1>LogSentry report</h1><p class="sub">SSH authentication log analysis</p>
<div class="cards">
<div class="card"><b>{len(events)}</b>events</div>
<div class="card"><b>{failed}</b>failed logins</div>
<div class="card"><b>{len(findings)}</b>findings</div>
</div>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Type</th><th>IP</th><th>User(s)</th><th>Count</th><th>First seen</th><th>Detail</th></tr>
{rows}</table>
<div class="two"><div><h2>Top attacking IPs</h2><table><tr><th>IP</th><th>Failed</th></tr>{ip_rows}</table></div>
<div><h2>Most-tried usernames</h2><table><tr><th>Username</th><th>Failed</th></tr>{user_rows}</table></div></div>
<h2>Suggested firewall rules</h2><p>Review carefully before running. Never block your own IP address.</p><ul>{rules}</ul>
</body></html>"""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(page)
