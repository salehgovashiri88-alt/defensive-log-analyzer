#!/usr/bin/env python3
"""Summarize HTTP access logs locally for defensive learning."""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^]]+\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)
AUTH_FAILURE_STATUSES = {401, 403}


@dataclass(frozen=True)
class LogRecord:
    ip: str
    request: str
    status: int


def parse_line(line: str) -> LogRecord | None:
    """Parse one Common Log Format or Combined Log Format record."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    return LogRecord(
        ip=match.group("ip"),
        request=match.group("request"),
        status=int(match.group("status")),
    )


def analyze_lines(lines: Iterable[str], threshold: int = 5) -> dict:
    """Summarize records and report IPs with repeated 401/403 responses."""
    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    total_lines = 0
    parsed_records = 0
    status_counts: Counter[int] = Counter()
    auth_failures: Counter[str] = Counter()

    for line in lines:
        total_lines += 1
        record = parse_line(line)
        if record is None:
            continue
        parsed_records += 1
        status_counts[record.status] += 1
        if record.status in AUTH_FAILURE_STATUSES:
            auth_failures[record.ip] += 1

    repeated_failures = [
        {"ip": ip, "count": count}
        for ip, count in sorted(auth_failures.items(), key=lambda item: (-item[1], item[0]))
        if count >= threshold
    ]
    return {
        "total_lines": total_lines,
        "parsed_records": parsed_records,
        "malformed_lines": total_lines - parsed_records,
        "status_counts": dict(sorted(status_counts.items())),
        "auth_failure_sources": repeated_failures,
        "threshold": threshold,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize a local HTTP access log for defensive review."
    )
    parser.add_argument("logfile", type=Path, help="path to an Apache/Nginx access log")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="minimum 401/403 responses from one IP to list (default: 5)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.threshold < 1:
        print("Error: threshold must be at least 1", file=sys.stderr)
        return 2

    try:
        with args.logfile.open("r", encoding="utf-8", errors="replace") as handle:
            report = analyze_lines(handle, threshold=args.threshold)
    except OSError as exc:
        print(f"Error: cannot read log file: {exc}", file=sys.stderr)
        return 2

    print(f"Lines: {report['total_lines']}")
    print(f"Parsed records: {report['parsed_records']}")
    print(f"Malformed/unrecognized lines: {report['malformed_lines']}")
    print("HTTP status counts:")
    if report["status_counts"]:
        for status, count in report["status_counts"].items():
            print(f"  {status}: {count}")
    else:
        print("  none")

    print(f"\nSources with at least {args.threshold} HTTP 401/403 responses:")
    if report["auth_failure_sources"]:
        for source in report["auth_failure_sources"]:
            print(f"  {source['ip']}: {source['count']}")
    else:
        print("  none")
    print("Repeated failures are a review signal, not proof of malicious activity.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
