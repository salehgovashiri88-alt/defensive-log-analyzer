#!/usr/bin/env python3
"""Summarize HTTP access logs locally for defensive learning."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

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
    method: str | None
    path: str | None


def parse_line(line: str) -> LogRecord | None:
    """Parse one Common/Combined Log Format record; return None for invalid lines."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    status = int(match.group("status"))
    if not 100 <= status <= 599:
        return None

    request = match.group("request")
    request_parts = request.split()
    method: str | None = None
    path: str | None = None
    if len(request_parts) >= 2 and request_parts[0] != "-":
        method = request_parts[0].upper()
        raw_target = request_parts[1]
        try:
            path = urlsplit(raw_target).path or "/"
        except ValueError:
            return None

    return LogRecord(
        ip=match.group("ip"),
        request=request,
        status=status,
        method=method,
        path=path,
    )


def _ranked(counter: Counter, limit: int) -> list[dict[str, int | str]]:
    return [
        {"value": str(value), "count": count}
        for value, count in sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:limit]
    ]


def analyze_lines(lines: Iterable[str], threshold: int = 5, top: int = 10) -> dict:
    """Summarize log records and flag repeat authentication failures for review."""
    if threshold < 1:
        raise ValueError("Threshold must be at least 1")
    if top < 1:
        raise ValueError("Top limit must be at least 1")

    total_lines = 0
    parsed_records = 0
    status_counts: Counter[int] = Counter()
    client_counts: Counter[str] = Counter()
    auth_failures: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()

    for line in lines:
        total_lines += 1
        record = parse_line(line)
        if record is None:
            continue

        parsed_records += 1
        status_counts[record.status] += 1
        client_counts[record.ip] += 1
        if record.status in AUTH_FAILURE_STATUSES:
            auth_failures[record.ip] += 1
        if record.path is not None:
            path_counts[record.path] += 1
        if record.method is not None:
            method_counts[record.method] += 1

    repeated_failures = [
        {"ip": ip, "count": count}
        for ip, count in sorted(auth_failures.items(), key=lambda item: (-item[1], item[0]))
        if count >= threshold
    ]
    client_error_count = sum(count for status, count in status_counts.items() if 400 <= status < 500)
    server_error_count = sum(count for status, count in status_counts.items() if 500 <= status < 600)

    return {
        "total_lines": total_lines,
        "parsed_records": parsed_records,
        "malformed_lines": total_lines - parsed_records,
        "status_counts": {str(status): count for status, count in sorted(status_counts.items())},
        "status_classes": {
            "2xx": sum(count for status, count in status_counts.items() if 200 <= status < 300),
            "3xx": sum(count for status, count in status_counts.items() if 300 <= status < 400),
            "4xx": client_error_count,
            "5xx": server_error_count,
        },
        "top_clients": _ranked(client_counts, top),
        "top_paths": _ranked(path_counts, top),
        "top_methods": _ranked(method_counts, top),
        "auth_failure_sources": repeated_failures,
        "auth_failure_threshold": threshold,
        "top_limit": top,
    }


def render_text(report: dict) -> str:
    """Render a report in a stable, readable text format."""
    lines = [
        f"Lines: {report['total_lines']}",
        f"Parsed records: {report['parsed_records']}",
        f"Malformed/unrecognized lines: {report['malformed_lines']}",
        "HTTP status counts:",
    ]
    if report["status_counts"]:
        lines.extend(f"  {status}: {count}" for status, count in report["status_counts"].items())
    else:
        lines.append("  none")

    lines.append("HTTP status classes:")
    lines.extend(f"  {status_class}: {count}" for status_class, count in report["status_classes"].items())

    for heading, key in [
        ("Top clients", "top_clients"),
        ("Top request paths", "top_paths"),
        ("Request methods", "top_methods"),
    ]:
        lines.append(f"{heading}:")
        if report[key]:
            lines.extend(f"  {item['value']}: {item['count']}" for item in report[key])
        else:
            lines.append("  none")

    lines.append(
        f"Sources with at least {report['auth_failure_threshold']} HTTP 401/403 responses:"
    )
    if report["auth_failure_sources"]:
        lines.extend(
            f"  {source['ip']}: {source['count']}"
            for source in report["auth_failure_sources"]
        )
    else:
        lines.append("  none")
    lines.append("Repeated failures are a review signal, not proof of malicious activity.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize a local HTTP access log for defensive review."
    )
    parser.add_argument("logfile", type=Path, help="path to an Apache/Nginx access log")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="minimum 401/403 responses from one IP to list (default: 5)",
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="number of top clients, paths, and methods to include (default: 10)",
    )
    parser.add_argument(
        "--format", choices=("text", "json"), default="text",
        help="report format (default: text)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.threshold < 1:
        print("Error: threshold must be at least 1", file=sys.stderr)
        return 2
    if args.top < 1:
        print("Error: top limit must be at least 1", file=sys.stderr)
        return 2

    try:
        with args.logfile.open("r", encoding="utf-8", errors="replace") as handle:
            report = analyze_lines(handle, threshold=args.threshold, top=args.top)
    except OSError as exc:
        print(f"Error: cannot read log file: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
