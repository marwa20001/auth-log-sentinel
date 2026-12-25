"""Text, JSON and self-contained HTML reports."""

from __future__ import annotations

import html
import json
from datetime import datetime

from .detect import Finding


def _default(o):
    if isinstance(o, datetime):
        return o.isoformat()
    raise TypeError(type(o))


def to_json(stats: dict, findings: list[Finding]) -> str:
    return json.dumps({"stats": stats, "findings": [f.to_dict() for f in findings]}, indent=2, default=_default)


def to_text(stats: dict, findings: list[Finding], limit: int = 25) -> str:
    lines = [
        f"events parsed: {stats['events']}  source IPs: {stats['distinct_source_ips']}",
        f"period: {stats['first']} to {stats['last']}",
        f"event types: {stats['by_kind']}",
        "most targeted usernames: " + ", ".join(f"{u} ({n})" for u, n in stats["top_failed_users"][:5]),
        "",
        f"{len(findings)} finding(s)",
    ]
    for f in findings[:limit]:
        lines.append(f"  [{f.severity.upper():8}] {f.rule:<30} {f.ip:<18} {f.summary}")
    if len(findings) > limit:
        lines.append(f"  ... {len(findings) - limit} more (use --format json for all)")
    return "\n".join(lines)


def to_html(stats: dict, findings: list[Finding]) -> str:
    e = html.escape
    colours = {"critical": "#b00020", "high": "#d35400", "medium": "#b7950b", "low": "#555"}
    rows = "\n".join(
        f"<tr><td style='color:{colours[f.severity]};font-weight:600'>{e(f.severity)}</td>"
        f"<td>{e(f.rule)}</td><td>{e(f.ip)}</td><td>{e(f.summary)}</td>"
        f"<td>{e(', '.join(map(str, f.users[:8])))}</td><td>{f.first_seen:%Y-%m-%d %H:%M}</td></tr>"
        for f in findings
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SSH authentication report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem}}th{{background:#f4f4f4}}</style>
</head><body>
<h1>SSH authentication report</h1>
<p>{stats['events']} events from {stats['distinct_source_ips']} addresses, {e(str(stats['first']))} to {e(str(stats['last']))}.</p>
<h2>Findings ({len(findings)})</h2>
<table><tr><th>Severity</th><th>Rule</th><th>Source</th><th>Summary</th><th>Users</th><th>First seen</th></tr>
{rows}
</table></body></html>
"""


def blocklist(findings: list[Finding], min_severity: str = "high") -> list[str]:
    """Single source addresses from findings at or above ``min_severity``.

    Printed for review only; the tool never changes firewall rules itself.
    """
    order = ["critical", "high", "medium", "low"]
    allowed = set(order[: order.index(min_severity) + 1])
    return sorted({f.ip for f in findings if f.severity in allowed and f.ip[0].isdigit() and " " not in f.ip})
