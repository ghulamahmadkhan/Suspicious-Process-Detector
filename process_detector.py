#!/usr/bin/env python3
"""CLI tool to scan running processes and flag suspicious behavior."""

from __future__ import annotations

import argparse
import re
import sys
from typing import Dict, List

import psutil


KNOWN_SUSPICIOUS_NAMES = {
    "mimikatz": "Known credential dumping tool",
    "netcat": "Known penetration testing tool",
    "nc": "Known penetration testing tool",
}


def looks_random_name(name: str) -> bool:
    """Heuristic for random-looking process names.

    Flags names that are long mixed-character tokens and do not resemble
    common executable naming patterns.
    """
    base = name.rsplit("/", 1)[-1].lower()

    # Ignore common/system-like names.
    if len(base) < 8:
        return False
    if base in {"systemd", "python", "python3", "chrome", "firefox"}:
        return False

    stem = re.sub(r"\.(exe|bin|sh|py)$", "", base)

    has_letter = any(c.isalpha() for c in stem)
    has_digit = any(c.isdigit() for c in stem)

    # Token with mixed letters/digits and high unique-char ratio can indicate
    # auto-generated/randomized names.
    unique_ratio = len(set(stem)) / max(len(stem), 1)
    mixed_chunks = bool(re.search(r"[a-z]{2,}\d{2,}|\d{2,}[a-z]{2,}", stem))

    return has_letter and has_digit and (unique_ratio > 0.7 or mixed_chunks)


def collect_processes() -> List[Dict[str, object]]:
    """Collect basic process details from the system."""
    processes: List[Dict[str, object]] = []

    # Prime cpu_percent calculations.
    for proc in psutil.process_iter(attrs=["pid"]):
        try:
            proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Short interval to get current CPU percentages.
    psutil.cpu_percent(interval=0.15)

    for proc in psutil.process_iter(attrs=["pid", "name", "memory_percent"]):
        try:
            info = proc.info
            processes.append(
                {
                    "name": info.get("name") or "<unknown>",
                    "pid": info["pid"],
                    "cpu": proc.cpu_percent(interval=None),
                    "memory": info.get("memory_percent") or 0.0,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return processes


def detect_suspicious(
    processes: List[Dict[str, object]], cpu_threshold: float
) -> List[Dict[str, object]]:
    """Return suspicious processes with reasons."""
    findings: List[Dict[str, object]] = []

    for proc in processes:
        reasons: List[str] = []
        name = str(proc["name"])
        name_lower = name.lower()
        cpu = float(proc["cpu"])

        if name_lower in KNOWN_SUSPICIOUS_NAMES:
            reasons.append(KNOWN_SUSPICIOUS_NAMES[name_lower])

        if cpu > cpu_threshold:
            reasons.append(f"Very high CPU usage ({cpu:.1f}% > {cpu_threshold:.1f}%)")

        if looks_random_name(name):
            reasons.append("Randomized process name")

        if reasons:
            findings.append(
                {
                    "name": name,
                    "pid": proc["pid"],
                    "cpu": cpu,
                    "memory": float(proc["memory"]),
                    "reasons": reasons,
                }
            )

    return findings


def print_report(findings: List[Dict[str, object]]) -> None:
    """Print a security report to stdout."""
    print("Scanning running processes...\n")

    if not findings:
        print("No suspicious processes detected.")
        return

    for finding in findings:
        print("⚠ Suspicious process detected:")
        print(f"Process: {finding['name']}")
        print(f"PID: {finding['pid']}")
        print(f"CPU: {finding['cpu']:.1f}%")
        print(f"Memory: {finding['memory']:.2f}%")
        print(f"Reason: {'; '.join(finding['reasons'])}")
        print()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan running processes and flag suspicious behavior."
    )
    parser.add_argument(
        "--cpu-threshold",
        type=float,
        default=50.0,
        help="CPU usage threshold to flag a process (default: 50.0)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        processes = collect_processes()
    except psutil.Error as exc:
        print(f"Failed to collect process information: {exc}", file=sys.stderr)
        return 1

    findings = detect_suspicious(processes, cpu_threshold=args.cpu_threshold)
    print_report(findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
