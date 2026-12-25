"""Parse OpenSSH authentication events from syslog or journald text output."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator

# "Dec 10 06:55:46 host sshd[24200]: message"  (classic syslog, no year)
SYSLOG = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$")
# "2026-12-25T10:00:01.123456+03:00 host sshd[123]: message"  (RFC 3339)
ISO = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$")

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
PATTERNS = [
    ("failed", re.compile(rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from {IP} port \d+")),
    ("accepted", re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} port \d+")),
    ("invalid_user", re.compile(rf"^Invalid user (?P<user>.*?) from {IP}(?: port \d+)?$")),
    ("max_attempts", re.compile(rf"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from {IP}")),
    ("break_in", re.compile(r"^reverse mapping checking getaddrinfo for \S+ \[(?P<ip>[0-9.]+)\] failed - POSSIBLE BREAK-IN ATTEMPT!")),
]


@dataclass(frozen=True)
class Event:
    ts: datetime
    kind: str  # failed | accepted | invalid_user | max_attempts | break_in
    ip: str
    user: str = ""
    method: str = ""
    invalid_user: bool = False
    host: str = ""


def parse_line(line: str, year: int = 2026) -> Event | None:
    line = line.rstrip("\n")
    m = SYSLOG.match(line)
    if m:
        ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
    else:
        m = ISO.match(line)
        if not m:
            return None
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00")).replace(tzinfo=None)
    msg = m["msg"]
    for kind, pat in PATTERNS:
        p = pat.match(msg)
        if p:
            g = p.groupdict()
            return Event(
                ts=ts,
                kind=kind,
                ip=g["ip"],
                user=(g.get("user") or "").strip(),
                method=g.get("method") or "",
                invalid_user=bool(g.get("invalid")) or kind == "invalid_user",
                host=m["host"],
            )
    return None


def parse(lines: Iterable[str], year: int = 2026) -> Iterator[Event]:
    """Yield events, handling the December to January rollover in syslog files."""
    last = None
    for line in lines:
        ev = parse_line(line, year)
        if ev is None:
            continue
        if last is not None and ev.ts < last and (last - ev.ts).days > 300:
            year += 1
            ev = parse_line(line, year)
        last = ev.ts
        yield ev
