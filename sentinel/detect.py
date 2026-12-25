"""Detection rules. Each returns a list of Finding objects.

Thresholds are deliberately configurable: a public bastion host and an
internal server need very different values.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from .parser import Event

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    severity: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    summary: str
    users: list = field(default_factory=list)
    count: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


@dataclass
class Config:
    window_minutes: int = 10
    brute_force_failures: int = 10
    spray_distinct_users: int = 5
    distributed_ips_per_user: int = 5
    compromise_prior_failures: int = 5


def _max_window(events: list[Event], window: timedelta):
    """Largest set of events inside any sliding window (events sorted by time)."""
    best, lo = (0, 0, 0), 0
    for hi in range(len(events)):
        while events[hi].ts - events[lo].ts > window:
            lo += 1
        if hi - lo + 1 > best[0]:
            best = (hi - lo + 1, lo, hi)
    return events[best[1] : best[2] + 1] if events else []


def failures_by_ip(events):
    out = defaultdict(list)
    for e in events:
        if e.kind == "failed":
            out[e.ip].append(e)
    return out


def brute_force(events: list[Event], cfg: Config) -> list[Finding]:
    found = []
    for ip, fails in failures_by_ip(events).items():
        w = _max_window(fails, timedelta(minutes=cfg.window_minutes))
        if len(w) >= cfg.brute_force_failures:
            users = sorted({e.user for e in w})
            found.append(Finding("brute_force", "high", ip, w[0].ts, w[-1].ts,
                                 f"{len(w)} failed logins in {cfg.window_minutes} min", users[:20], len(w)))
    return found


def password_spray(events: list[Event], cfg: Config) -> list[Finding]:
    """Many different usernames tried from one address."""
    per_ip = defaultdict(list)
    for e in events:
        if e.kind in ("failed", "invalid_user"):
            per_ip[e.ip].append(e)
    found = []
    for ip, evs in per_ip.items():
        users = sorted({e.user for e in evs})
        if len(users) >= cfg.spray_distinct_users:
            found.append(Finding("username_enumeration_or_spray", "medium", ip, evs[0].ts, evs[-1].ts,
                                 f"{len(users)} distinct usernames tried", users[:20], len(evs)))
    return found


def distributed_attack(events: list[Event], cfg: Config) -> list[Finding]:
    """One account attacked from many addresses (botnet pattern)."""
    per_user = defaultdict(list)
    for e in events:
        if e.kind == "failed" and not e.invalid_user:
            per_user[e.user].append(e)
    found = []
    for user, evs in per_user.items():
        ips = sorted({e.ip for e in evs})
        if len(ips) >= cfg.distributed_ips_per_user:
            found.append(Finding("distributed_attack", "high", f"{len(ips)} addresses", evs[0].ts, evs[-1].ts,
                                 f"account '{user}' targeted from {len(ips)} addresses", [user], len(evs)))
    return found


def suspicious_success(events: list[Event], cfg: Config) -> list[Finding]:
    """A successful login from an address that failed repeatedly just before."""
    recent = defaultdict(list)
    found = []
    window = timedelta(minutes=cfg.window_minutes * 6)
    for e in events:
        if e.kind == "failed":
            recent[e.ip].append(e.ts)
        elif e.kind == "accepted":
            prior = [t for t in recent[e.ip] if e.ts - t <= window]
            if len(prior) >= cfg.compromise_prior_failures:
                found.append(Finding("success_after_failures", "critical", e.ip, min(prior), e.ts,
                                     f"login as '{e.user}' ({e.method}) after {len(prior)} failures",
                                     [e.user], len(prior)))
            if e.user == "root":
                found.append(Finding("root_login", "medium", e.ip, e.ts, e.ts,
                                     f"direct root login ({e.method})", ["root"], 1))
    return found


def run_all(events: list[Event], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    events = sorted(events, key=lambda e: e.ts)
    findings = (brute_force(events, cfg) + password_spray(events, cfg)
                + distributed_attack(events, cfg) + suspicious_success(events, cfg))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], -f.count))


def stats(events: list[Event]) -> dict:
    kinds = defaultdict(int)
    for e in events:
        kinds[e.kind] += 1
    fails = [e for e in events if e.kind == "failed"]
    top_users = defaultdict(int)
    for e in fails:
        top_users[e.user] += 1
    return {
        "events": len(events),
        "by_kind": dict(kinds),
        "distinct_source_ips": len({e.ip for e in events}),
        "first": min((e.ts for e in events), default=None),
        "last": max((e.ts for e in events), default=None),
        "top_failed_users": sorted(top_users.items(), key=lambda kv: -kv[1])[:10],
    }
