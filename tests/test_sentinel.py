from datetime import datetime, timedelta

import pytest

from sentinel.cli import main
from sentinel.detect import Config, run_all, stats
from sentinel.parser import parse, parse_line
from sentinel.report import blocklist, to_html, to_json, to_text


def line(t: datetime, msg: str, host="srv") -> str:
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S} {host} sshd[{1000 + t.second}]: {msg}"


T0 = datetime(2026, 3, 5, 2, 0, 0)


def test_parse_variants():
    e = parse_line("Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2")
    assert (e.kind, e.user, e.ip, e.invalid_user, e.method) == ("failed", "webmaster", "173.234.31.186", True, "password")
    e = parse_line("Mar  5 02:00:00 h sshd[1]: Accepted publickey for alice from 10.0.0.5 port 50000 ssh2: RSA SHA256:abc")
    assert (e.kind, e.user, e.method) == ("accepted", "alice", "publickey")
    e = parse_line("2026-12-25T10:00:01.5+03:00 h sshd[7]: Invalid user oracle from 203.0.113.9 port 4444")
    assert e.kind == "invalid_user" and e.ts == datetime(2026, 12, 25, 10, 0, 1, 500000)
    e = parse_line("2026-12-25T10:00:01Z h sshd[7]: Invalid user x from 1.2.3.4")
    assert e.ts == datetime(2026, 12, 25, 10, 0, 1)
    e = parse_line("2026-12-25T10:00:01.123456789+0300 h sshd[7]: Invalid user x from 1.2.3.4")
    assert e.ts == datetime(2026, 12, 25, 10, 0, 1, 123456)
    e = parse_line("Dec 10 06:55:46 LabSZ sshd[1]: reverse mapping checking getaddrinfo for x.example [1.2.3.4] failed - POSSIBLE BREAK-IN ATTEMPT!")
    assert e.kind == "break_in" and e.ip == "1.2.3.4"
    e = parse_line("Mar  5 02:00:00 h sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2")
    assert e.ip == "2001:db8::1"
    assert parse_line("Mar  5 02:00:00 h CRON[1]: session opened") is None
    assert parse_line("garbage") is None


def test_year_rollover():
    lines = [line(datetime(2026, 12, 31, 23, 59, 0), "Invalid user a from 1.1.1.1"),
             line(datetime(2027, 1, 1, 0, 1, 0), "Invalid user b from 1.1.1.1")]
    evs = list(parse(lines, year=2026))
    assert evs[1].ts.year == 2027


def attack_log():
    lines = []
    for i in range(30):  # brute force against root from one IP
        lines.append(line(T0 + timedelta(seconds=10 * i), f"Failed password for root from 6.6.6.6 port {4000 + i} ssh2"))
    for i, u in enumerate(["admin", "oracle", "test", "guest", "ubuntu", "pi"]):  # enumeration
        lines.append(line(T0 + timedelta(minutes=20, seconds=i), f"Invalid user {u} from 7.7.7.7 port 5000"))
    for i in range(8):  # distributed attack on 'deploy'
        lines.append(line(T0 + timedelta(minutes=30, seconds=i), f"Failed password for deploy from 9.9.9.{i} port 6000 ssh2"))
    for i in range(6):  # compromise: failures then success
        lines.append(line(T0 + timedelta(minutes=40, seconds=i), f"Failed password for bob from 5.5.5.5 port 7000 ssh2"))
    lines.append(line(T0 + timedelta(minutes=41), "Accepted password for bob from 5.5.5.5 port 7001 ssh2"))
    lines.append(line(T0 + timedelta(minutes=50), "Accepted publickey for alice from 10.0.0.5 port 50000 ssh2"))
    return lines


def test_rules_fire_on_attacks():
    findings = run_all(list(parse(attack_log())))
    rules = {(f.rule, f.ip) for f in findings}
    assert ("brute_force", "6.6.6.6") in rules
    assert ("username_enumeration_or_spray", "7.7.7.7") in rules
    assert ("distributed_attack", "8 addresses") in rules
    assert ("success_after_failures", "5.5.5.5") in rules
    assert findings[0].severity == "critical"
    assert not any(f.ip == "10.0.0.5" for f in findings)


def test_normal_activity_is_quiet():
    lines = [line(T0 + timedelta(hours=i), f"Accepted publickey for alice from 10.0.0.{i} port 1 ssh2") for i in range(10)]
    lines.append(line(T0, "Failed password for alice from 10.0.0.1 port 1 ssh2"))
    assert run_all(list(parse(lines))) == []


def test_thresholds_are_configurable():
    evs = list(parse(attack_log()))
    strict = run_all(evs, Config(brute_force_failures=100))
    assert not any(f.rule == "brute_force" for f in strict)


def test_reports_and_blocklist():
    evs = list(parse(attack_log()))
    findings = run_all(evs)
    s = stats(evs)
    assert '"findings"' in to_json(s, findings)
    assert "finding(s)" in to_text(s, findings)
    page = to_html(s, findings)
    assert page.startswith("<!DOCTYPE html>") and "6.6.6.6" in page
    assert blocklist(findings) == ["5.5.5.5", "6.6.6.6"]


def test_html_escapes_usernames():
    evs = list(parse([line(T0 + timedelta(seconds=i), f"Invalid user <script>{i} from 1.1.1.1") for i in range(6)]))
    assert "<script>" not in to_html(stats(evs), run_all(evs))


def test_cli(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(attack_log()) + "\n")
    assert main([str(log)]) == 1  # critical finding present
    assert "success_after_failures" in capsys.readouterr().out
    out = tmp_path / "r.html"
    main([str(log), "--format", "html", "-o", str(out)])
    assert out.read_text().startswith("<!DOCTYPE html>")
    main([str(log), "--blocklist"])
    assert capsys.readouterr().out.split() == ["5.5.5.5", "6.6.6.6"]
    assert main([str(tmp_path / "missing.log")]) == 2
