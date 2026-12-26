# Auth Log Sentinel: SSH Attack Detection

[![tests](https://github.com/marwa20001/auth-log-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/marwa20001/auth-log-sentinel/actions/workflows/tests.yml)

A small security tool that reads SSH authentication logs and reports attacks: **brute force, username enumeration and password spraying, distributed (botnet) attacks on one account, and successful logins that follow a burst of failures**. It produces a terminal summary, JSON for other tools, a self-contained HTML report, and a reviewed block list.

Standard library only, so it runs on any server with Python 3.10+.

## Detection rules

| Rule | Severity | Fires when (defaults, all configurable) |
|---|---|---|
| `success_after_failures` | critical | a login succeeds from an address with ≥ 5 failures in the previous hour |
| `brute_force` | high | ≥ 10 failed logins from one address inside any 10-minute window |
| `distributed_attack` | high | one real account fails from ≥ 5 different addresses |
| `username_enumeration_or_spray` | medium | one address tries ≥ 5 different usernames |
| `root_login` | medium | a direct `root` login succeeds |

The exit code is 1 when a critical finding exists, so the tool can run from cron and trigger an alert.

## Parsing

Understands OpenSSH messages in classic syslog (`/var/log/auth.log`, `/var/log/secure`) and RFC 3339 timestamps (`journalctl --output short-iso`, rsyslog high precision):

`Failed password|publickey|none for [invalid user] USER from IP`, `Accepted ... for USER from IP`, `Invalid user USER from IP`, `maximum authentication attempts exceeded`, and `POSSIBLE BREAK-IN ATTEMPT` reverse-DNS warnings. IPv4 and IPv6 addresses are supported. Syslog lines have no year, so the year is passed with `--year`, and a December-to-January rollover inside one file is handled.

## Usage

```bash
python -m sentinel /var/log/auth.log
python -m sentinel auth.log --format html -o report.html
python -m sentinel auth.log --format json -o findings.json
python -m sentinel auth.log --blocklist           # high/critical single sources, one per line
journalctl -u ssh --output short-iso | python -m sentinel -
python -m sentinel auth.log --window 5 --brute-force 20 --spray-users 8
```

The block list is printed for a person to review. The tool never edits firewall rules.

## Results on real logs

Run on the public **LogHub OpenSSH_2k** sample ([logpai/loghub](https://github.com/logpai/loghub), 2,000 lines from an internet-facing server; the file has no year, so `--year 2026` was assumed):

```
events parsed: 721  source IPs: 25
event types: {'break_in': 85, 'invalid_user': 113, 'failed': 522, 'accepted': 1}
most targeted usernames: root (368), admin (45), support (6), oracle (6), uucp (5)

11 finding(s)
  [HIGH    ] distributed_attack             10 addresses       account 'root' targeted from 10 addresses
  [HIGH    ] brute_force                    183.62.140.253     279 failed logins in 10 min
  [HIGH    ] brute_force                    187.141.143.180    80 failed logins in 10 min
  [HIGH    ] brute_force                    103.99.0.122       30 failed logins in 10 min
  ...
  [MEDIUM  ] username_enumeration_or_spray  187.141.143.180    28 distinct usernames tried
```

Over four hours, 720 of the 721 parsed events were failures, invalid usernames or break-in warnings; `root` received 368 of 522 failed logins. The single successful login came from an address with no prior failures, so it was correctly not flagged. The log has no ground-truth labels, so this shows what the rules surface rather than a measured accuracy.

Full outputs: [`results/loghub_openssh_2k.json`](results/loghub_openssh_2k.json) and [`results/loghub_openssh_2k.html`](results/loghub_openssh_2k.html).

## Tests

```bash
pip install pytest && pytest -q     # 8 tests
```

Tests cover every message format, the year rollover, each rule on a constructed attack log, silence on normal activity, configurable thresholds, HTML escaping of attacker-controlled usernames, and the CLI.

## Hardening advice the findings point to

* Disable password authentication (`PasswordAuthentication no`) and use keys.
* Disable direct root login (`PermitRootLogin no`).
* Rate-limit with `fail2ban` or firewall rules, using the block list as input after review.

## Data credit

The sample log comes from LogHub (Zhu, He, He, Liu and Lyu, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023; https://github.com/logpai/loghub). LogHub's licence makes its datasets freely available for research or academic work, and asks that any use refer to the repository and cite the paper. The log is not committed here; the files in `results/` are the tool's output on it, so they contain addresses and usernames that appear in that public sample.

## License

MIT (the code in this repository).
