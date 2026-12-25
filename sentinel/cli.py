"""auth-log-sentinel command line.

    python -m sentinel /var/log/auth.log
    python -m sentinel auth.log --format html -o report.html
    journalctl -u ssh --output short-iso | python -m sentinel -
"""

from __future__ import annotations

import argparse
import sys

from .detect import Config, run_all, stats
from .parser import parse
from .report import blocklist, to_html, to_json, to_text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel", description=__doc__.splitlines()[0])
    ap.add_argument("log", help="log file, or - for stdin")
    ap.add_argument("--year", type=int, default=2026, help="year for syslog lines that omit it")
    ap.add_argument("--format", choices=["text", "json", "html"], default="text")
    ap.add_argument("-o", "--output")
    ap.add_argument("--window", type=int, default=10, help="minutes")
    ap.add_argument("--brute-force", type=int, default=10, help="failures per window")
    ap.add_argument("--spray-users", type=int, default=5)
    ap.add_argument("--blocklist", action="store_true", help="print high-severity source IPs only")
    args = ap.parse_args(argv)

    try:
        fh = sys.stdin if args.log == "-" else open(args.log, encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    with fh:
        events = list(parse(fh, args.year))
    cfg = Config(window_minutes=args.window, brute_force_failures=args.brute_force,
                 spray_distinct_users=args.spray_users)
    findings = run_all(events, cfg)
    if args.blocklist:
        out = "\n".join(blocklist(findings))
    else:
        s = stats(events)
        out = {"text": to_text, "json": to_json, "html": to_html}[args.format](s, findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out + "\n")
    else:
        print(out)
    return 1 if any(f.severity == "critical" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
