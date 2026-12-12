#!/usr/bin/env python3
"""
auth_log_analyzer.py - Home SOC Monitoring Lab

Reads a Linux authentication log (/var/log/auth.log) and reports:
  * failed SSH login count by source IP
  * failed SSH login count by username
  * the time of each security-relevant event
  * accounts with repeated failures
  * threshold-based alerts:
      - N or more failed logins from one IP inside a time window (brute force)
      - a successful login from an IP that just triggered a brute-force alert
      - successful logins from IPs outside an optional allowlist
      - sudo use by watched accounts

It understands both timestamp styles Ubuntu uses:
  * RFC 3339 / ISO 8601  (Ubuntu 24.04 default)
        2026-12-11T16:31:25.667680+00:00 endpoint-01 sshd[21319]: Failed password ...
  * Classic syslog       (older Ubuntu, many tutorials)
        Dec 11 16:31:25 endpoint-01 sshd[21319]: Failed password ...
    Classic lines have no year, so --year (default: current UTC year) is used.

Only the Python standard library is used. Safe to run on a copy of the log;
it never modifies the input file.

Usage examples:
    python3 auth_log_analyzer.py auth.log
    python3 auth_log_analyzer.py auth.log --threshold 3 --window 120
    python3 auth_log_analyzer.py auth.log --allow-ip 192.168.50.1 --watch-user labtest
    python3 auth_log_analyzer.py auth.log --json > report.json

Exit codes:
    0  analysis finished, no alerts
    1  analysis finished, one or more alerts raised
    2  bad input (missing/unreadable file, invalid arguments)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

# Refuse absurdly large inputs instead of hanging (a home-lab auth.log is KBs/MBs).
MAX_FILE_BYTES = 200 * 1024 * 1024  # 200 MB

# --------------------------------------------------------------------------- #
# Regular expressions
# --------------------------------------------------------------------------- #

# Header of an RFC 3339 line: timestamp, host, program[pid]:, message
ISO_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>\(?[\w\-./]+\)?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

# Header of a classic syslog line: "Mon DD HH:MM:SS host program[pid]: message"
SYSLOG_HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>\(?[\w\-./]+\)?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
# (program names like "(systemd)" and "(sd-pam)" appear in Ubuntu 24.04 auth.log)

# sshd messages
FAILED_PASSWORD = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
DISCONNECTED = re.compile(r"^Disconnected from user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)")

# sudo: "labtest : TTY=pts/1 ; PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id"
# Non-interactive sudo (sudo -S over ssh) has no TTY field, so it is optional.
SUDO_CMD = re.compile(
    r"^\s*(?P<user>[\w.\-]+)\s+:\s+(?:TTY=(?P<tty>\S+)\s+;\s+)?PWD=(?P<pwd>.+?)\s+;\s+"
    r"USER=(?P<target>\S+)\s+;\s+COMMAND=(?P<command>.+)$"
)

# user management (useradd / userdel / groupadd)
NEW_USER = re.compile(r"^new user: name=(?P<user>[^,]+),")
DELETE_USER = re.compile(r"^delete user '(?P<user>[^']+)'")


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class AuthEvent:
    """One security-relevant line, normalised."""

    timestamp: datetime
    host: str
    kind: str  # ssh_failed | ssh_invalid_user | ssh_accepted | ssh_disconnect | sudo | user_added | user_deleted
    user: Optional[str] = None
    src_ip: Optional[str] = None
    detail: str = ""
    line_no: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class Alert:
    rule: str
    # Same bands as the Wazuh dashboard so both tools speak the same language:
    # low = level 0-6, medium = 7-11, high = 12-14, critical = 15+
    severity: str  # low | medium | high | critical
    timestamp: datetime
    message: str
    src_ip: Optional[str] = None
    user: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class Report:
    source_file: str
    lines_total: int = 0
    lines_parsed: int = 0
    lines_skipped: int = 0
    events: list = field(default_factory=list)
    failed_by_ip: Counter = field(default_factory=Counter)
    failed_by_user: Counter = field(default_factory=Counter)
    repeated_failure_accounts: dict = field(default_factory=dict)
    alerts: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def parse_timestamp(raw: str, default_year: int) -> datetime:
    """Turn either timestamp style into a timezone-aware UTC datetime.

    Raises ValueError if the text is not a valid timestamp.
    """
    raw = raw.strip()
    if raw[:4].isdigit():  # ISO / RFC 3339
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        ts = datetime.fromisoformat(raw)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)
    # Classic syslog: collapse the double space used for single-digit days
    cleaned = re.sub(r"\s+", " ", raw)
    ts = datetime.strptime(f"{default_year} {cleaned}", "%Y %b %d %H:%M:%S")
    return ts.replace(tzinfo=timezone.utc)


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_line(line: str, line_no: int = 0, default_year: Optional[int] = None) -> Optional[AuthEvent]:
    """Parse one auth.log line.

    Returns an AuthEvent for security-relevant lines, or None for lines that are
    well-formed but not interesting (e.g. "Server listening on ...").
    Raises ValueError for lines that do not look like syslog at all.
    """
    if default_year is None:
        default_year = datetime.now(timezone.utc).year

    line = line.rstrip("\r\n")
    if not line.strip():
        return None

    header = ISO_HEADER.match(line) or SYSLOG_HEADER.match(line)
    if not header:
        raise ValueError(f"line {line_no}: not a recognised syslog line")

    ts = parse_timestamp(header.group("ts"), default_year)
    host = header.group("host")
    prog = header.group("prog")
    msg = header.group("msg")

    def event(kind, user=None, ip=None, detail=""):
        if ip is not None and not _valid_ip(ip):
            ip = None  # keep the event, drop a malformed IP rather than trusting it
        return AuthEvent(ts, host, kind, user, ip, detail, line_no)

    if prog == "sshd":
        m = FAILED_PASSWORD.match(msg)
        if m:
            kind = "ssh_invalid_user" if m.group("invalid") else "ssh_failed"
            return event(kind, m.group("user"), m.group("ip"), f"port {m.group('port')}")
        m = INVALID_USER.match(msg)
        if m:
            # sshd logs "Invalid user" AND "Failed password for invalid user" for the
            # same attempt; only the latter is counted, so this is informational.
            return None
        m = ACCEPTED.match(msg)
        if m:
            return event("ssh_accepted", m.group("user"), m.group("ip"), m.group("method"))
        m = DISCONNECTED.match(msg)
        if m:
            return event("ssh_disconnect", m.group("user"), m.group("ip"))
        return None

    if prog == "sudo":
        m = SUDO_CMD.match(msg)
        if m:
            detail = f"as {m.group('target')}: {m.group('command').strip()}"
            if m.group("tty"):
                detail += f" (tty {m.group('tty')})"
            else:
                detail += " (no tty)"
            return event("sudo", m.group("user"), None, detail)
        return None

    if prog == "useradd":
        m = NEW_USER.match(msg)
        if m:
            return event("user_added", m.group("user").strip())
        return None

    if prog == "userdel":
        m = DELETE_USER.match(msg)
        if m:
            return event("user_deleted", m.group("user"))
        return None

    return None


def read_events(path: str, default_year: Optional[int] = None) -> Report:
    """Validate the input file and parse it into a Report (no alerts yet)."""
    if not path or not isinstance(path, str):
        raise ValueError("a log file path is required")
    if not os.path.exists(path):
        raise FileNotFoundError(f"file not found: {path}")
    if not os.path.isfile(path):
        raise ValueError(f"not a regular file: {path}")
    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        raise ValueError(f"file is {size} bytes, larger than the {MAX_FILE_BYTES} byte limit")

    report = Report(source_file=path)
    # errors="replace" keeps going if the log contains a stray non-UTF-8 byte
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, start=1):
            report.lines_total += 1
            try:
                ev = parse_line(line, line_no, default_year)
            except ValueError:
                report.lines_skipped += 1
                continue
            report.lines_parsed += 1
            if ev is not None:
                report.events.append(ev)

    report.events.sort(key=lambda e: (e.timestamp, e.line_no))
    return report


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

FAILED_KINDS = ("ssh_failed", "ssh_invalid_user")


def analyse(
    report: Report,
    threshold: int = 3,
    window_seconds: int = 120,
    allow_ips: Iterable[str] = (),
    watch_users: Iterable[str] = (),
    success_after_failure_seconds: int = 300,
) -> Report:
    """Fill in the counters and alerts on a parsed Report."""
    if not isinstance(threshold, int) or threshold < 1:
        raise ValueError("threshold must be a positive integer")
    if not isinstance(window_seconds, int) or window_seconds < 1:
        raise ValueError("window must be a positive number of seconds")

    allow_ips = set(allow_ips)
    for ip in allow_ips:
        if not _valid_ip(ip):
            raise ValueError(f"invalid --allow-ip value: {ip}")
    watch_users = set(watch_users)

    window = timedelta(seconds=window_seconds)
    saf_window = timedelta(seconds=success_after_failure_seconds)

    recent_failures = defaultdict(list)      # ip -> [timestamps inside the window]
    bruteforce_flagged_at = {}               # ip -> last time a brute-force alert fired
    failures_by_user_times = defaultdict(list)

    for ev in report.events:
        if ev.kind in FAILED_KINDS:
            key_ip = ev.src_ip or "unknown"
            report.failed_by_ip[key_ip] += 1
            report.failed_by_user[ev.user or "unknown"] += 1
            failures_by_user_times[ev.user or "unknown"].append(ev.timestamp)

            # sliding window per source IP
            times = [t for t in recent_failures[key_ip] if ev.timestamp - t <= window]
            times.append(ev.timestamp)
            recent_failures[key_ip] = times
            if len(times) == threshold:  # alert once when the threshold is first reached
                bruteforce_flagged_at[key_ip] = ev.timestamp
                report.alerts.append(Alert(
                    rule="BRUTE_FORCE",
                    severity="medium",
                    timestamp=ev.timestamp,
                    src_ip=ev.src_ip,
                    user=ev.user,
                    message=(f"{threshold} failed SSH logins from {key_ip} within "
                             f"{window_seconds}s (last target user: {ev.user})"),
                ))

        elif ev.kind == "ssh_accepted":
            flagged = bruteforce_flagged_at.get(ev.src_ip or "unknown")
            if flagged and ev.timestamp - flagged <= saf_window:
                report.alerts.append(Alert(
                    rule="SUCCESS_AFTER_FAILURES",
                    severity="high",
                    timestamp=ev.timestamp,
                    src_ip=ev.src_ip,
                    user=ev.user,
                    message=(f"successful SSH login for {ev.user} from {ev.src_ip} "
                             f"after a brute-force alert from the same IP"),
                ))
            if allow_ips and ev.src_ip not in allow_ips:
                report.alerts.append(Alert(
                    rule="UNUSUAL_SOURCE_IP",
                    severity="medium",
                    timestamp=ev.timestamp,
                    src_ip=ev.src_ip,
                    user=ev.user,
                    message=(f"SSH login for {ev.user} from {ev.src_ip}, "
                             f"not in allowlist {sorted(allow_ips)}"),
                ))

        elif ev.kind == "sudo" and ev.user in watch_users:
            report.alerts.append(Alert(
                rule="WATCHED_USER_SUDO",
                severity="medium",
                timestamp=ev.timestamp,
                user=ev.user,
                message=f"sudo by watched account {ev.user}: {ev.detail}",
            ))

        elif ev.kind == "user_added":
            report.alerts.append(Alert(
                rule="NEW_USER",
                severity="medium",
                timestamp=ev.timestamp,
                user=ev.user,
                message=f"new local account created: {ev.user}",
            ))

    # accounts with repeated failures (>= threshold in total, any time)
    for user, times in failures_by_user_times.items():
        if len(times) >= threshold:
            report.repeated_failure_accounts[user] = {
                "failures": len(times),
                "first": min(times).isoformat(),
                "last": max(times).isoformat(),
            }

    report.alerts.sort(key=lambda a: a.timestamp)
    return report


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def render_text(report: Report, show_all_events: bool = False) -> str:
    out = []
    add = out.append
    add("=" * 72)
    add("AUTH LOG ANALYSIS REPORT - Home SOC Monitoring Lab")
    add("=" * 72)
    add(f"Source file   : {report.source_file}")
    add(f"Lines read    : {report.lines_total}  (parsed {report.lines_parsed}, "
        f"skipped malformed {report.lines_skipped})")
    add(f"Events found  : {len(report.events)}")
    if report.events:
        add(f"Time range    : {report.events[0].timestamp.isoformat()}  ->  "
            f"{report.events[-1].timestamp.isoformat()}")
    add("")

    add("Failed SSH logins by source IP")
    add("-" * 40)
    if report.failed_by_ip:
        for ip, n in report.failed_by_ip.most_common():
            add(f"  {ip:<20} {n}")
    else:
        add("  none")
    add("")

    add("Failed SSH logins by username")
    add("-" * 40)
    if report.failed_by_user:
        for user, n in report.failed_by_user.most_common():
            add(f"  {user:<20} {n}")
    else:
        add("  none")
    add("")

    add("Accounts with repeated failures")
    add("-" * 40)
    if report.repeated_failure_accounts:
        for user, info in report.repeated_failure_accounts.items():
            add(f"  {user:<12} {info['failures']} failures  {info['first']} -> {info['last']}")
    else:
        add("  none")
    add("")

    kinds = ("ssh_failed", "ssh_invalid_user", "ssh_accepted", "sudo", "user_added", "user_deleted")
    shown = report.events if show_all_events else [e for e in report.events if e.kind in kinds]
    add(f"Event timeline ({len(shown)} events, UTC)")
    add("-" * 40)
    for e in shown:
        who = e.user or "-"
        ip = e.src_ip or "-"
        add(f"  {e.timestamp.strftime('%Y-%m-%d %H:%M:%S')}  {e.kind:<17} user={who:<10} ip={ip:<15} {e.detail}")
    add("")

    add(f"ALERTS ({len(report.alerts)})")
    add("-" * 40)
    if report.alerts:
        for a in report.alerts:
            add(f"  [{a.severity.upper():<8}] {a.timestamp.strftime('%Y-%m-%d %H:%M:%S')}  "
                f"{a.rule}: {a.message}")
    else:
        add("  none")
    add("=" * 72)
    return "\n".join(out)


def render_json(report: Report) -> str:
    return json.dumps({
        "source_file": report.source_file,
        "lines_total": report.lines_total,
        "lines_parsed": report.lines_parsed,
        "lines_skipped": report.lines_skipped,
        "failed_by_ip": dict(report.failed_by_ip),
        "failed_by_user": dict(report.failed_by_user),
        "repeated_failure_accounts": report.repeated_failure_accounts,
        "events": [e.to_dict() for e in report.events],
        "alerts": [a.to_dict() for a in report.alerts],
    }, indent=2)


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #

def positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a whole number")
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Summarise SSH failures, sudo use and account changes in a Linux auth.log, "
                    "and raise threshold-based alerts.")
    p.add_argument("logfile", help="path to an auth.log file (copy it off the endpoint first)")
    p.add_argument("--threshold", type=positive_int, default=3,
                   help="failed logins from one IP that trigger a brute-force alert (default 3)")
    p.add_argument("--window", type=positive_int, default=120,
                   help="sliding window in seconds for the threshold (default 120)")
    p.add_argument("--allow-ip", action="append", default=[], metavar="IP",
                   help="approved admin source IP; logins from any other IP are flagged (repeatable)")
    p.add_argument("--watch-user", action="append", default=[], metavar="USER",
                   help="account whose sudo use should be flagged (repeatable)")
    p.add_argument("--year", type=positive_int, default=None,
                   help="year for classic 'Mon DD HH:MM:SS' lines (default: current UTC year)")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--all-events", action="store_true",
                   help="include disconnects in the text timeline")
    return p


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = read_events(args.logfile, args.year)
        analyse(report, args.threshold, args.window, args.allow_ip, args.watch_user)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"error: permission denied reading {args.logfile} "
              f"(copy it with sudo first, e.g. sudo cp /var/log/auth.log ~/)", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(render_json(report) if args.json else render_text(report, args.all_events))
    return 1 if report.alerts else 0


if __name__ == "__main__":
    sys.exit(main())
