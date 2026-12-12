"""
Unit tests for scripts/auth_log_analyzer.py

Run from the repository root:
    python3 -m unittest discover -s tests -v
(or `pytest tests/` if pytest is installed)

Log lines below are copied from the lab endpoint's real /var/log/auth.log
(Ubuntu 24.04, RFC 3339 timestamps) plus classic-syslog equivalents.
"""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import auth_log_analyzer as ala  # noqa: E402

SAMPLE_LOG = os.path.join(ROOT, "test-data", "sample_auth.log")

FAILED_ISO = ("2026-12-11T16:31:25.667680+00:00 endpoint-01 sshd[21319]: "
              "Failed password for labtest from 192.168.50.10 port 39716 ssh2")
FAILED_INVALID_ISO = ("2026-12-11T16:40:00.000000+00:00 endpoint-01 sshd[22000]: "
                      "Failed password for invalid user admin from 192.168.50.30 port 40000 ssh2")
ACCEPTED_ISO = ("2026-12-11T16:31:43.939954+00:00 endpoint-01 sshd[21327]: "
                "Accepted password for labtest from 192.168.50.10 port 35640 ssh2")
SUDO_TTY_ISO = ("2026-12-11T16:07:11.000000+00:00 endpoint-01 sudo:  labtest : TTY=pts/1 ; "
                "PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id")
SUDO_NOTTY_ISO = ("2026-12-11T16:31:44.000000+00:00 endpoint-01 sudo:  labtest : "
                  "PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id")
USERADD_ISO = ("2026-12-11T16:07:42.663519+00:00 endpoint-01 useradd[20974]: new user: "
               "name=tempuser, UID=1002, GID=1002, home=/home/tempuser, shell=/bin/bash, from=/dev/pts/0")
USERDEL_ISO = "2026-12-11T16:07:47.698135+00:00 endpoint-01 userdel[20986]: delete user 'tempuser'"
SYSTEMD_ISO = ("2026-12-11T16:06:23.589275+00:00 endpoint-01 (systemd): pam_unix(systemd-user:session): "
               "session opened for user labtest(uid=1001) by labtest(uid=0)")
FAILED_SYSLOG = ("Dec 11 16:31:25 endpoint-01 sshd[21319]: "
                 "Failed password for labtest from 192.168.50.10 port 39716 ssh2")
FAILED_SYSLOG_1DIGIT = ("Dec  1 09:05:07 endpoint-01 sshd[100]: "
                        "Failed password for labtest from 192.168.50.10 port 39716 ssh2")


def failed_line(second, ip="192.168.50.10", user="labtest", minute=31):
    return (f"2026-12-11T16:{minute:02d}:{second:02d}.000000+00:00 endpoint-01 sshd[1]: "
            f"Failed password for {user} from {ip} port 40000 ssh2")


def accepted_line(second, ip="192.168.50.10", user="labtest", minute=31):
    return (f"2026-12-11T16:{minute:02d}:{second:02d}.000000+00:00 endpoint-01 sshd[2]: "
            f"Accepted password for {user} from {ip} port 40001 ssh2")


def write_tmp(lines):
    fh = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8")
    fh.write("\n".join(lines) + "\n")
    fh.close()
    return fh.name


class TestTimestamps(unittest.TestCase):
    def test_iso_timestamp_is_utc(self):
        ts = ala.parse_timestamp("2026-12-11T20:31:25.5+04:00", 2026)
        self.assertEqual(ts, datetime(2026, 12, 11, 16, 31, 25, 500000, tzinfo=timezone.utc))

    def test_iso_z_suffix(self):
        ts = ala.parse_timestamp("2026-12-11T16:31:25Z", 2026)
        self.assertEqual(ts.hour, 16)

    def test_classic_syslog_uses_given_year(self):
        ts = ala.parse_timestamp("Dec 11 16:31:25", 2025)
        self.assertEqual(ts, datetime(2025, 12, 11, 16, 31, 25, tzinfo=timezone.utc))

    def test_classic_single_digit_day_with_double_space(self):
        ts = ala.parse_timestamp("Dec  1 09:05:07", 2026)
        self.assertEqual((ts.month, ts.day, ts.hour), (12, 1, 9))

    def test_bad_timestamp_raises(self):
        with self.assertRaises(ValueError):
            ala.parse_timestamp("Foo 99 99:99:99", 2026)


class TestParseLine(unittest.TestCase):
    def test_failed_password_iso(self):
        ev = ala.parse_line(FAILED_ISO)
        self.assertEqual((ev.kind, ev.user, ev.src_ip), ("ssh_failed", "labtest", "192.168.50.10"))
        self.assertEqual(ev.timestamp.second, 25)

    def test_failed_password_classic_syslog(self):
        ev = ala.parse_line(FAILED_SYSLOG, default_year=2026)
        self.assertEqual((ev.kind, ev.user, ev.src_ip), ("ssh_failed", "labtest", "192.168.50.10"))
        self.assertEqual(ev.timestamp.year, 2026)

    def test_failed_password_classic_single_digit_day(self):
        ev = ala.parse_line(FAILED_SYSLOG_1DIGIT, default_year=2026)
        self.assertEqual(ev.timestamp.day, 1)

    def test_failed_password_invalid_user(self):
        ev = ala.parse_line(FAILED_INVALID_ISO)
        self.assertEqual((ev.kind, ev.user, ev.src_ip), ("ssh_invalid_user", "admin", "192.168.50.30"))

    def test_accepted_password(self):
        ev = ala.parse_line(ACCEPTED_ISO)
        self.assertEqual((ev.kind, ev.user, ev.src_ip, ev.detail),
                         ("ssh_accepted", "labtest", "192.168.50.10", "password"))

    def test_sudo_with_tty(self):
        ev = ala.parse_line(SUDO_TTY_ISO)
        self.assertEqual((ev.kind, ev.user), ("sudo", "labtest"))
        self.assertIn("/usr/bin/id", ev.detail)
        self.assertIn("tty pts/1", ev.detail)

    def test_sudo_without_tty(self):
        # This is the case that Wazuh rule v2 missed in live testing.
        ev = ala.parse_line(SUDO_NOTTY_ISO)
        self.assertEqual((ev.kind, ev.user), ("sudo", "labtest"))
        self.assertIn("no tty", ev.detail)

    def test_useradd_and_userdel(self):
        self.assertEqual(ala.parse_line(USERADD_ISO).kind, "user_added")
        self.assertEqual(ala.parse_line(USERADD_ISO).user, "tempuser")
        self.assertEqual(ala.parse_line(USERDEL_ISO).kind, "user_deleted")

    def test_parenthesised_program_name_is_valid_but_ignored(self):
        self.assertIsNone(ala.parse_line(SYSTEMD_ISO))

    def test_uninteresting_line_returns_none(self):
        line = "2026-12-11T15:43:19.693107+00:00 endpoint-01 sshd[1067]: Server listening on 0.0.0.0 port 22."
        self.assertIsNone(ala.parse_line(line))

    def test_blank_line_returns_none(self):
        self.assertIsNone(ala.parse_line("   \n"))

    def test_garbage_line_raises(self):
        with self.assertRaises(ValueError):
            ala.parse_line("this is not a log line at all")

    def test_malformed_ip_is_dropped_not_trusted(self):
        line = ("2026-12-11T16:31:25+00:00 endpoint-01 sshd[1]: "
                "Failed password for labtest from 999.1.1.1 port 1 ssh2")
        ev = ala.parse_line(line)
        self.assertEqual(ev.kind, "ssh_failed")
        self.assertIsNone(ev.src_ip)


class TestAnalysis(unittest.TestCase):
    def analyse_lines(self, lines, **kwargs):
        path = write_tmp(lines)
        try:
            report = ala.read_events(path)
            return ala.analyse(report, **kwargs)
        finally:
            os.unlink(path)

    def rules(self, report):
        return [a.rule for a in report.alerts]

    def test_counts_by_ip_and_user(self):
        r = self.analyse_lines([failed_line(1), failed_line(2, user="root"),
                                failed_line(3, ip="192.168.50.30")])
        self.assertEqual(r.failed_by_ip["192.168.50.10"], 2)
        self.assertEqual(r.failed_by_ip["192.168.50.30"], 1)
        self.assertEqual(r.failed_by_user["labtest"], 2)
        self.assertEqual(r.failed_by_user["root"], 1)

    def test_bruteforce_alert_at_threshold(self):
        r = self.analyse_lines([failed_line(1), failed_line(5), failed_line(9)], threshold=3)
        self.assertEqual(self.rules(r), ["BRUTE_FORCE"])
        self.assertEqual(r.alerts[0].timestamp.second, 9)

    def test_no_alert_below_threshold(self):
        r = self.analyse_lines([failed_line(1), failed_line(5)], threshold=3)
        self.assertEqual(r.alerts, [])

    def test_no_alert_when_failures_spread_outside_window(self):
        lines = [failed_line(0, minute=10), failed_line(0, minute=13), failed_line(0, minute=16)]
        r = self.analyse_lines(lines, threshold=3, window_seconds=120)
        self.assertNotIn("BRUTE_FORCE", self.rules(r))

    def test_bruteforce_counts_per_ip_not_globally(self):
        lines = [failed_line(1, ip="192.168.50.10"), failed_line(2, ip="192.168.50.30"),
                 failed_line(3, ip="192.168.50.40")]
        r = self.analyse_lines(lines, threshold=3)
        self.assertNotIn("BRUTE_FORCE", self.rules(r))

    def test_success_after_failures(self):
        lines = [failed_line(1), failed_line(5), failed_line(9), accepted_line(12)]
        r = self.analyse_lines(lines, threshold=3)
        self.assertEqual(self.rules(r), ["BRUTE_FORCE", "SUCCESS_AFTER_FAILURES"])
        self.assertEqual(r.alerts[1].severity, "high")

    def test_success_from_different_ip_is_not_success_after_failures(self):
        lines = [failed_line(1), failed_line(5), failed_line(9), accepted_line(12, ip="192.168.50.1")]
        r = self.analyse_lines(lines, threshold=3)
        self.assertNotIn("SUCCESS_AFTER_FAILURES", self.rules(r))

    def test_unusual_source_ip_with_allowlist(self):
        lines = [accepted_line(1, ip="192.168.50.1"), accepted_line(2, ip="192.168.50.10")]
        r = self.analyse_lines(lines, allow_ips=["192.168.50.1"])
        self.assertEqual(self.rules(r), ["UNUSUAL_SOURCE_IP"])
        self.assertEqual(r.alerts[0].src_ip, "192.168.50.10")

    def test_no_unusual_ip_alerts_without_allowlist(self):
        r = self.analyse_lines([accepted_line(1, ip="192.168.50.10")])
        self.assertEqual(r.alerts, [])

    def test_watched_user_sudo_only(self):
        admin_sudo = SUDO_TTY_ISO.replace("labtest :", "endpadmin :")
        r = self.analyse_lines([SUDO_TTY_ISO, SUDO_NOTTY_ISO, admin_sudo], watch_users=["labtest"])
        self.assertEqual(self.rules(r), ["WATCHED_USER_SUDO", "WATCHED_USER_SUDO"])

    def test_new_user_alert(self):
        r = self.analyse_lines([USERADD_ISO, USERDEL_ISO])
        self.assertEqual(self.rules(r), ["NEW_USER"])

    def test_repeated_failure_accounts(self):
        r = self.analyse_lines([failed_line(s) for s in (1, 2, 3, 4)], threshold=3)
        self.assertEqual(r.repeated_failure_accounts["labtest"]["failures"], 4)

    def test_malformed_lines_are_counted_and_skipped(self):
        r = self.analyse_lines([failed_line(1), "garbage", "more garbage", failed_line(2)])
        self.assertEqual((r.lines_total, r.lines_skipped), (4, 2))
        self.assertEqual(r.failed_by_ip["192.168.50.10"], 2)


class TestInputValidation(unittest.TestCase):
    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            ala.read_events("/no/such/file.log")

    def test_directory_instead_of_file(self):
        with self.assertRaises(ValueError):
            ala.read_events(tempfile.gettempdir())

    def test_empty_path(self):
        with self.assertRaises(ValueError):
            ala.read_events("")

    def test_bad_threshold(self):
        with self.assertRaises(ValueError):
            ala.analyse(ala.Report("x"), threshold=0)

    def test_bad_window(self):
        with self.assertRaises(ValueError):
            ala.analyse(ala.Report("x"), window_seconds=-5)

    def test_bad_allow_ip(self):
        with self.assertRaises(ValueError):
            ala.analyse(ala.Report("x"), allow_ips=["not-an-ip"])

    def test_non_utf8_bytes_do_not_crash(self):
        fh = tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False)
        fh.write(FAILED_ISO.encode() + b"\n\xff\xfe broken bytes\n")
        fh.close()
        try:
            r = ala.read_events(fh.name)
            self.assertEqual(len(r.events), 1)
        finally:
            os.unlink(fh.name)


class TestCommandLine(unittest.TestCase):
    def test_exit_code_2_for_missing_file(self):
        import io
        from contextlib import redirect_stderr
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(ala.main(["/no/such/file.log"]), 2)
        self.assertIn("file not found", err.getvalue())

    def test_cli_rejects_zero_threshold(self):
        import io
        from contextlib import redirect_stderr
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ala.main([SAMPLE_LOG, "--threshold", "0"])

    def test_exit_code_1_when_alerts_on_sample(self):
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            self.assertEqual(ala.main([SAMPLE_LOG]), 1)

    def test_json_output_is_valid(self):
        import io
        import json
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            ala.main([SAMPLE_LOG, "--json"])
        data = json.loads(buf.getvalue())
        self.assertIn("alerts", data)
        self.assertEqual(data["failed_by_ip"].get("192.168.50.10"), 4)


class TestRealSample(unittest.TestCase):
    """End-to-end check on the real excerpt from the lab endpoint."""

    def test_sample_reproduces_lab_findings(self):
        report = ala.analyse(ala.read_events(SAMPLE_LOG), threshold=3, window_seconds=120,
                             allow_ips=["192.168.50.1"], watch_users=["labtest"])
        rules = [a.rule for a in report.alerts]
        self.assertEqual(report.lines_skipped, 0)
        self.assertEqual(report.failed_by_ip["192.168.50.10"], 4)
        self.assertIn("BRUTE_FORCE", rules)
        self.assertIn("SUCCESS_AFTER_FAILURES", rules)
        self.assertIn("UNUSUAL_SOURCE_IP", rules)
        self.assertIn("WATCHED_USER_SUDO", rules)
        self.assertIn("NEW_USER", rules)
        bf = next(a for a in report.alerts if a.rule == "BRUTE_FORCE")
        self.assertEqual(bf.timestamp.strftime("%H:%M:%S"), "16:31:35")


if __name__ == "__main__":
    unittest.main(verbosity=2)
