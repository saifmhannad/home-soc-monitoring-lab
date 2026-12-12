# auth_log_analyzer.py

A small, dependency-free Python tool that reads a Linux `auth.log` and reports what a SOC analyst would want to know first:

- failed SSH logins **by source IP** and **by username**
- the **time of each** security-relevant event (SSH success/failure, sudo, user added/deleted)
- **accounts with repeated failures**
- **threshold-based alerts**:

Severities use the same bands as the Wazuh dashboard (low 0-6, medium 7-11, high 12-14, critical 15+) and match the equivalent Wazuh rule levels.

| Alert | Severity | Fires when |
|---|---|---|
| `BRUTE_FORCE` | medium | `--threshold` (default 3) failed logins from one IP inside `--window` seconds (default 120) |
| `SUCCESS_AFTER_FAILURES` | high | a successful login from an IP that triggered `BRUTE_FORCE` in the previous 5 minutes |
| `UNUSUAL_SOURCE_IP` | medium | a successful login from an IP not given with `--allow-ip` (only if an allowlist is set) |
| `WATCHED_USER_SUDO` | medium | sudo used by an account given with `--watch-user` |
| `NEW_USER` | medium | `useradd` created a local account |

It mirrors the Wazuh custom rules in `detections/wazuh/` so the two can be cross-checked: on the lab data both flag the brute force at **16:31:35 UTC** and the success-after-failures at **16:31:43 UTC** on 2026-12-11.

## Requirements

Python 3.8+ and nothing else (standard library only). See `../requirements.txt`.

## Usage

Copy the log off the endpoint first (the analyzer never touches the live file):

```bash
# from the Windows host, using the lab's SSH port forward
scp -P 2223 endpadmin@127.0.0.1:/var/log/auth.log ./auth.local.log
```

Then run it:

```bash
python3 scripts/auth_log_analyzer.py test-data/sample_auth.log
python3 scripts/auth_log_analyzer.py test-data/sample_auth.log --allow-ip 192.168.50.1 --watch-user labtest
python3 scripts/auth_log_analyzer.py test-data/sample_auth.log --threshold 5 --window 300
python3 scripts/auth_log_analyzer.py test-data/sample_auth.log --json > report.json
python3 scripts/auth_log_analyzer.py old-ubuntu-auth.log --year 2025   # classic "Dec 11 16:31:25" lines
```

Exit codes: `0` no alerts, `1` alerts raised, `2` bad input. The non-zero code on alerts makes it usable in a cron job or CI check.

## Example input and output

- Input: [`../test-data/sample_auth.log`](../test-data/sample_auth.log), a 77-line excerpt of the endpoint's real auth.log covering the lab test window (2026-12-11 16:04 to 16:32 UTC). Lab IPs are private RFC 1918 addresses inside the isolated VirtualBox network. No passwords appear in auth.log.
- Text output: [`../test-data/sample_output.txt`](../test-data/sample_output.txt)
- JSON output: [`../test-data/sample_output.json`](../test-data/sample_output.json)

Alert section of the text output:

```
ALERTS (8)
----------------------------------------
  [MEDIUM  ] 2026-12-11 16:04:31  NEW_USER: new local account created: labtest
  [MEDIUM  ] 2026-12-11 16:07:11  WATCHED_USER_SUDO: sudo by watched account labtest: as root: /usr/bin/id (tty pts/1)
  [MEDIUM  ] 2026-12-11 16:07:42  NEW_USER: new local account created: tempuser
  [MEDIUM  ] 2026-12-11 16:10:30  UNUSUAL_SOURCE_IP: SSH login for labtest from 192.168.50.10, not in allowlist ['192.168.50.1']
  [MEDIUM  ] 2026-12-11 16:31:35  BRUTE_FORCE: 3 failed SSH logins from 192.168.50.10 within 120s (last target user: labtest)
  [HIGH    ] 2026-12-11 16:31:43  SUCCESS_AFTER_FAILURES: successful SSH login for labtest from 192.168.50.10 after a brute-force alert from the same IP
  [MEDIUM  ] 2026-12-11 16:31:43  UNUSUAL_SOURCE_IP: SSH login for labtest from 192.168.50.10, not in allowlist ['192.168.50.1']
  [MEDIUM  ] 2026-12-11 16:31:44  WATCHED_USER_SUDO: sudo by watched account labtest: as root: /usr/bin/id (no tty)
```

## Input validation and error handling

- missing path, missing file, a directory instead of a file, or a file over 200 MB: clear error, exit code `2`
- unreadable file (permissions): tells you to copy it with `sudo` first, exit code `2`
- `--threshold` / `--window` must be whole numbers of 1 or more; `--allow-ip` must be a valid IP
- lines that are not syslog at all are **counted and skipped**, never crash the run (`skipped malformed N` in the header)
- non-UTF-8 bytes are replaced instead of raising
- an impossible IP inside a log line (e.g. `999.1.1.1`) is dropped instead of trusted

## Tests

```bash
python3 -m unittest discover -s tests -v
```

43 tests in [`../tests/test_auth_log_analyzer.py`](../tests/test_auth_log_analyzer.py) cover timestamp parsing (ISO and classic, single-digit days), every parser branch (failed, invalid user, accepted, sudo with and without TTY, useradd/userdel, ignored lines, garbage), the alert logic (threshold, sliding window, per-IP counting, success-after-failure, allowlist, watched users), input validation, the CLI exit codes and JSON output, and an end-to-end run on the real sample. Latest run: [`../test-data/test_results.txt`](../test-data/test_results.txt).

## Limitations

- Reads a file after the fact; it is not a real-time monitor (Wazuh does that part).
- Brute-force detection is per source IP. A distributed attack using many IPs at low rate would not cross the threshold.
- Only password/publickey SSH, sudo and useradd/userdel messages are understood; other PAM services (su, login on tty) are ignored.
- Classic syslog lines have no year; logs that span New Year need `--year` handled per file.
- Built and tested against Ubuntu 24.04 OpenSSH and sudo message formats; other distros may word messages differently.
