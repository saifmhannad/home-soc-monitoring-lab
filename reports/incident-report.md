# Incident Report: SSH Password Guessing Followed by Successful Login and Privilege Use on endpoint-01

| Field | Value |
|---|---|
| Incident ID | HSOC-2026-001 |
| Report date | 2026-12-12 |
| Analyst | Saif Mhannad (lab owner) |
| Status | Closed: authorized simulation, no real compromise |
| Severity | **High** |
| Detection source | Wazuh 4.14.11 custom rules `100100`, `100101`, `100102`, `100103`; confirmed with `scripts/auth_log_analyzer.py` |

> **Lab context.** This incident was deliberately generated as an authorized test inside the isolated Home SOC lab (see `test-data/test-execution-log.md`, tests 1R, 2R, 3R). It is written up **as if it were real** to practise the incident-response process. The final verdict section states the actual outcome.

---

## 1. Executive summary

On **11 December 2026 between 16:31:25 and 16:31:44 UTC**, the Linux server `endpoint-01` received four failed SSH password attempts for the account `labtest` from internal address `192.168.50.10`, followed three seconds later by a **successful login** from the same address. Within the same second, the session used `sudo` to run a command as **root**, then disconnected.

Wazuh raised a Medium alert for password guessing at 16:31:36 and a **High** alert for "successful login after repeated failures" at 16:31:44. The pattern matches a password-guessing attack that succeeded and was immediately followed by a check of root access.

Investigation found the activity was limited to a single read-only command (`id`), no accounts were created, no files were changed, and the session lasted under one second. The source was the lab's own SIEM server, running an authorized test script. **No data was accessed or changed, and no real compromise occurred.** Had this been real, the account would be considered compromised, and the containment steps in section 9 would apply.

## 2. Timeline (UTC)

| Time (2026-12-11) | Source | Event |
|---|---|---|
| 16:04:31 | auth.log / Wazuh `100104` | Account `labtest` created by `endpadmin` (test setup) |
| 16:05:18 | auth.log | `labtest` added to the `sudo` group by `endpadmin` |
| 16:31:23.6 | auth.log | `pam_unix(sshd:auth): authentication failure; rhost=192.168.50.10 user=labtest` |
| 16:31:25.7 | auth.log / Wazuh `5760` | **Failed password** for `labtest` from 192.168.50.10 port 39716 |
| 16:31:30.4 | auth.log / Wazuh `5760` | **Failed password** for `labtest` from 192.168.50.10 port 39722 |
| 16:31:35.5 | auth.log / Wazuh `5760` | **Failed password** for `labtest` from 192.168.50.10 port 54776 |
| 16:31:36 | Wazuh `100100` (level 10) | **ALERT: 3 or more failed SSH logins from 192.168.50.10 within 2 minutes** |
| 16:31:40.6 | auth.log / Wazuh `5760` | **Failed password** for `labtest` from 192.168.50.10 port 54780 |
| 16:31:43.9 | auth.log | **Accepted password** for `labtest` from 192.168.50.10 port 35640; systemd-logind "New session 14 of user labtest" |
| 16:31:44 | Wazuh `100101` (level 12) | **ALERT: successful SSH login for labtest from 192.168.50.10 after repeated failures** |
| 16:31:44.3 | auth.log / Wazuh `5402` | `sudo: labtest : PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id` (no TTY) |
| 16:31:44.3 | auth.log | Session closed: "Disconnected from user labtest 192.168.50.10 port 35640"; "Removed session 14" |
| 16:34 approx. | Analyst | Alerts reviewed in `alerts.json`; investigation started |

**Related follow-up activity (2026-12-12):**

| Time (2026-12-12) | Source | Event |
|---|---|---|
| 16:35:52 | auth.log / Wazuh `100102` (level 8) | `labtest` logged in again from **192.168.50.10** (unusual internal source), no failures beforehand |
| 16:35:53 | auth.log / Wazuh `100103` (level 7) | `sudo -S id` by `labtest`, no TTY |

Total dwell time on day 1: **0.4 seconds** from successful login to disconnect.

## 3. Affected asset

| Item | Value |
|---|---|
| Hostname | endpoint-01 |
| IP | 192.168.50.20 (lab network `soclab`, 192.168.50.0/24) |
| OS | Ubuntu Server 24.04.5 LTS, kernel 6.8.0-155-generic |
| Role | Monitored Linux endpoint (Wazuh agent ID 001) |
| Exposed service | OpenSSH on 22/tcp, password authentication enabled |
| Affected account | `labtest` (UID 1001), member of `sudo` |
| Business impact | None (lab system, no data) |

## 4. Indicators of compromise

| Type | Indicator | Notes |
|---|---|---|
| Source IP | `192.168.50.10` | Internal: the soc-server VM. Not an approved SSH source for endpoint-01 |
| Target account | `labtest` | Local account with sudo rights |
| Behaviour | 4 failed passwords in 15 s, then success 3 s later | Classic guessing-then-success pattern |
| Behaviour | `sudo` with no TTY immediately after login | Typical of scripted/automated access, not a human at a terminal |
| Command | `/usr/bin/id` as root | Privilege check; read-only |
| Source ports | 39716, 39722, 54776, 54780 (failures), 35640 (success) | New TCP connection for every attempt (tool behaviour) |
| sshd PIDs | 21319, 21321, 21323, 21325, 21327 / session 14 | For correlation in the journal |
| Wazuh rules | 100100 -> 100101 -> 5402 (day 1); 100102 -> 100103 (day 2) | Alert chain |

## 5. Evidence

| Evidence | Location |
|---|---|
| Raw auth.log from endpoint-01 (copied via `scp`, not committed) | `test-data/auth.local.log` (local only) |
| Sanitized excerpt of the same log | [`test-data/sample_auth.log`](../test-data/sample_auth.log) |
| Wazuh alerts (`/var/ossec/logs/alerts/alerts.json` on soc-server), extracted with a Python one-liner | `screenshots/09-live-alerts-after-v2.png`, `screenshots/12-live-alerts-v3-1-pass.png` |
| Test command output: 4x "Permission denied", success, `uid=0(root)` | `screenshots/08-scripted-bruteforce-test.png` |
| Independent analysis with the Python analyzer | [`test-data/sample_output.txt`](../test-data/sample_output.txt) |
| Test execution log | [`test-data/test-execution-log.md`](../test-data/test-execution-log.md) |

Key raw lines (from endpoint-01 `/var/log/auth.log`):

```
2026-12-11T16:31:25.667680+00:00 endpoint-01 sshd[21319]: Failed password for labtest from 192.168.50.10 port 39716 ssh2
2026-12-11T16:31:30.418458+00:00 endpoint-01 sshd[21321]: Failed password for labtest from 192.168.50.10 port 39722 ssh2
2026-12-11T16:31:35.513702+00:00 endpoint-01 sshd[21323]: Failed password for labtest from 192.168.50.10 port 54776 ssh2
2026-12-11T16:31:40.605986+00:00 endpoint-01 sshd[21325]: Failed password for labtest from 192.168.50.10 port 54780 ssh2
2026-12-11T16:31:43.939954+00:00 endpoint-01 sshd[21327]: Accepted password for labtest from 192.168.50.10 port 35640 ssh2
2026-12-11T16:31:44.278080+00:00 endpoint-01 sudo:  labtest : PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id
2026-12-11T16:31:44.280569+00:00 endpoint-01 sshd[21385]: Disconnected from user labtest 192.168.50.10 port 35640
```

Two independent tools agree: Wazuh alerted at 16:31:36 / 16:31:44 and the Python analyzer at 16:31:35 / 16:31:43 (the 1 s difference is Wazuh's manager receive time vs the endpoint's log time).

## 6. Analysis

**What the attacker (simulated) did.** Four passwords were tried against one known account, one new SSH connection per attempt, about 5 seconds apart. The fifth connection used the correct password. The session ran a single command, `sudo id`, without allocating a terminal, then closed. This is consistent with an automated tool: no interactive shell, no typing delay, a privilege check, then exit.

**Why it matters.** The account is in the `sudo` group, so a working password means **full root access** to the server. The `id` command is what an attacker or script runs to confirm that access before doing something real.

**What did not happen.** For the whole window there were no new accounts (D5 silent between 16:07:47 and the end of testing), no changes to critical files (D6 silent after 16:08), no further sudo commands, and no other logins from the source. The session lasted 0.4 s.

**Source assessment.** `192.168.50.10` is the lab's SIEM server, not the approved admin host (`192.168.50.1`). In a real environment, attack traffic coming from the security server would itself be alarming and would trigger an investigation of that server.

**Classification.** Pattern: **malicious** (password guessing followed by successful login and privilege use). Actual verdict after investigation: **benign, authorized simulation** (matches test 1R/2R/3R in the test execution log, run by the lab owner with `sshpass`).

**Detection quality.** All four expected alerts fired. Built-in Wazuh rules alone would have **missed** this: brute-force rule `5712` needs 8 failures, and the built-in success-after-failure rule `40112` only chains from `5712`. Only the custom rules `100100`/`100101` caught it.

## 7. Severity and justification

**High.**

| Factor | Assessment |
|---|---|
| Was authentication bypassed? | Yes, a valid password was obtained after guessing |
| Privilege gained | Root via sudo (confirmed by `uid=0(root)`) |
| Data accessed or changed | None found |
| Persistence | None found (no new users, keys, or file changes) |
| Scope | One host, one account |
| Duration | Under 1 second |

Not **Critical**, because there was no evidence of impact (data access, persistence, lateral movement from endpoint-01) and the scope is one lab host. Not **Medium**, because valid credentials plus confirmed root access is a full compromise of the host if real.

## 8. Containment steps (if this were real)

1. **Kill active sessions** for the account: `sudo pkill -KILL -u labtest`
2. **Lock the account**: `sudo usermod -L labtest` and `sudo chage -E0 labtest`
3. **Block the source IP** on endpoint-01: `sudo ufw deny from 192.168.50.10 to any port 22`
4. **Remove sudo rights** pending review: `sudo gpasswd -d labtest sudo`
5. **Isolate the source host** (soc-server) for investigation, since attack traffic came from it.
6. Preserve evidence first: copy `/var/log/auth.log`, `journalctl -o export`, and the Wazuh alerts before changes rotate them.

## 9. Eradication and recovery

1. **Reset the password** for `labtest` to a strong unique value; force change at next login (`chage -d 0`).
2. **Check for persistence** on endpoint-01: `~labtest/.ssh/authorized_keys`, `crontab -l -u labtest`, `/etc/cron*`, new systemd units, `/etc/sudoers.d/`, UID 0 accounts (`awk -F: '$3==0' /etc/passwd`).
3. Verify critical file integrity: the Wazuh FIM history for `/etc/passwd`, `shadow`, `group`, `sudoers`, `sshd_config` shows no changes after 16:08 UTC.
4. Investigate the **source host** for how the script and the password got there.
5. Unlock the account only after the owner confirms and the review is complete; restore sudo rights only if justified.
6. Monitor `labtest` and `192.168.50.10` closely for 7 days (Wazuh already alerts on both via D3/D4).

## 10. Lessons learned

| Area | Lesson |
|---|---|
| Detection | Default Wazuh rules are tuned for noisy internet-facing servers (8 failures). Small or internal environments need lower thresholds, or slow attacks slip through. |
| Detection | A success-after-failure correlation is far more valuable than counting failures alone. It is the alert that matters. |
| Testing | The first manual test never produced a single failed login (the correct password was entered, then the clipboard pasted it on right-click). **Always confirm the test event exists in the source log before tuning a rule.** Scripting the test fixed it and made it repeatable. |
| Rule engineering | Three tuning rounds were needed: first-time sudo is a different rule (`5403`), non-interactive sudo has no `TTY=` field, and Wazuh `<regex>` runs on the message after the syslog header is stripped. Every fix was added to the `wazuh-logtest` sample so it can't regress. |
| Evidence | Ubuntu 24.04 writes RFC 3339 timestamps in auth.log; tools expecting `Dec 11 16:31:25` silently miss events. |
| Response | Having a second, independent tool (Python analyzer) to confirm the SIEM's timeline increased confidence in the findings. |

## 11. Preventive recommendations

1. **Disable SSH password authentication** and use keys: `PasswordAuthentication no` in `/etc/ssh/sshd_config` (the single most effective fix).
2. **Restrict SSH sources**: `AllowUsers *@192.168.50.1` or a `ufw` rule allowing 22/tcp only from the admin host.
3. **Rate-limit or auto-block** guessing: enable Wazuh active response `firewall-drop` on rule `100100`, or deploy `fail2ban`.
4. **Least privilege**: test and service accounts should not be in the `sudo` group; use specific `sudoers` entries where needed.
5. **MFA for SSH** (e.g. TOTP via `pam_google_authenticator`) for any account that keeps password login.
6. **Enable host firewalls** (`ufw`) on all lab VMs, allowing only 22, 443, 1514, 1515 from the lab subnet.
7. **Extend detections**: alert on new `authorized_keys`, cron and systemd persistence, and outbound connections from servers.
