"""
Command-line entry point:  python -m app scan <logfile> [--all]

`python -m app` runs this file because it's the package's __main__ module.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.ingestion.parsers import parse_line

_MAX_REQUEST_WIDTH = 70


def scan(path: Path, show_all: bool) -> int:
    engine = RuleEngine()
    total = malformed = 0
    flagged: Counter[Severity] = Counter()

    print(f"{'LINE':>4}  {'SEV':<6} {'SCORE':>5}  {'RULES':<34} {'IP':<15} REQUEST")
    with path.open(encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            total += 1
            entry = parse_line(line)
            if entry is None:
                malformed += 1
                continue

            result = engine.score(entry)
            if result.matches:
                flagged[result.severity] += 1
            elif not show_all:
                continue

            rules = ",".join(m.rule for m in result.matches) or "-"
            request = f"{entry.method} {entry.path}"
            if entry.query_string:
                request += "?" + entry.query_string
            if len(request) > _MAX_REQUEST_WIDTH:
                request = request[:_MAX_REQUEST_WIDTH - 3] + "..."
            print(f"{line_no:>4}  {result.severity:<6} {result.score:>5.2f}  "
                  f"{rules:<34} {entry.ip:<15} {request}")

    print(f"\n{total} lines | {total - malformed} parsed | {malformed} malformed | "
          f"flagged: HIGH {flagged[Severity.HIGH]}, MEDIUM {flagged[Severity.MEDIUM]}, "
          f"LOW {flagged[Severity.LOW]}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app",
                                     description="Web threat detection")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="scan an nginx access log with the rule engine")
    scan_cmd.add_argument("logfile", type=Path)
    scan_cmd.add_argument("--all", action="store_true",
                          help="also show requests that matched no rule")

    args = parser.parse_args(argv)
    if not args.logfile.is_file():
        print(f"error: {args.logfile} is not a file", file=sys.stderr)
        return 2
    return scan(args.logfile, args.all)


if __name__ == "__main__":
    sys.exit(main())
