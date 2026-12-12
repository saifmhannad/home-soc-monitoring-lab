# Detections

Six detections (nine Wazuh rules) built for the lab, each mapped to MITRE ATT&CK, tested with safe events, and tuned until it fired correctly both offline (`wazuh-logtest`) and live.

Severity uses the Wazuh dashboard bands: **Low** 0-6, **Medium** 7-11, **High** 12-14, **Critical** 15+.

| # | Detection | Wazuh rule(s) | Data source | Trigger | Severity | MITRE | Live result |
|---|---|---|---|---|---|---|---|
| D1 | [Multiple failed SSH logins](failed-ssh-logins.md) | 100100 | journald: sshd | 3+ failed passwords from one IP in 120 s | Medium (10) | T1110.001 | ✅ 2026-12-11 16:31:36 |
| D2 | [Success after repeated failures](ssh-success-after-failures.md) | 100101 | journald: sshd | success from an IP that fired D1 in last 300 s | High (12) | T1110, T1078 | ✅ 2026-12-11 16:31:44 |
| D3 | [Login from unusual internal IP](unusual-login-source.md) | 100102 (+100108 baseline) | journald: sshd | success not from approved admin source 192.168.50.1 | Medium (8) | T1021.004 | ✅ 2026-12-12 16:35:52 |
| D4 | [sudo by test user](suspicious-sudo-use.md) | 100103 | journald: sudo | sudo (5402/5403) by `labtest` | Medium (7) | T1548.003 | ✅ 2026-12-12 16:35:54 |
| D5 | [New user created / deleted](new-user-created.md) | 100104, 100105 | journald: useradd, userdel | any new / deleted local account | Medium (10) / Low (6) | T1136.001, T1531 | ✅ 2026-12-11 16:04:31, 16:07:42, 16:07:47 |
| D6 | [Critical system file changed](critical-file-change.md) | 100106, 100107 | Wazuh FIM (real-time) | `/etc/passwd`, `shadow`, `group`, `gshadow`, `sudoers`, `sshd_config`; `/opt/soc-lab/*` | High (12) / Medium (7) | T1098, T1565.001 | ✅ 18 events + 2026-12-11 16:07:52 |

## Files

| Path | What it is |
|---|---|
| [`wazuh/home_soc_lab_rules.xml`](wazuh/home_soc_lab_rules.xml) | Current rules (v3.1), deployed to `/var/ossec/etc/rules/` on soc-server |
| [`wazuh/home_soc_lab_rules.v1.xml`](wazuh/home_soc_lab_rules.v1.xml), [`v2`](wazuh/home_soc_lab_rules.v2.xml) | Earlier versions, kept to show the tuning history |
| [`wazuh/logtest/`](wazuh/logtest/) | Synthetic sample logs and expected results for `wazuh-logtest` |

## Deploying the rules

From the Windows host (lab SSH port forward to soc-server on 2222):

```bash
scp -P 2222 detections/wazuh/home_soc_lab_rules.xml detections/wazuh/logtest/sample.log socadmin@127.0.0.1:/tmp/
```

On soc-server:

```bash
sudo cp /tmp/home_soc_lab_rules.xml /var/ossec/etc/rules/home_soc_lab_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/home_soc_lab_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager      # -t = syntax check first
sudo /var/ossec/bin/wazuh-logtest < /tmp/sample.log 2>&1 | grep -E "^\s+(id|description): '"
```

## Tuning history (what went wrong and how it was fixed)

| Round | Problem found | Root cause | Fix |
|---|---|---|---|
| v1 -> v2 | D1/D2 never fired | The manual test never produced a failed login (correct password typed). Rule was fine, **test was invalid** | Scripted the test with `sshpass` so it is repeatable |
| v1 -> v2 | D4 missed labtest's first sudo | A user's first sudo is built-in `5403`, not `5402` | `if_sid 5402, 5403` |
| v1 -> v2 | D3 flagged the approved host, missed the real one | `<srcip>!192.168.50.1</srcip>` did not behave as expected | Allowlist rule `100108` placed first |
| v2 -> v3 | D3 still flagged the approved host | `<srcip>` allowlist did not take effect live | `<match>` / `<match negate="yes">` on the literal log text |
| v2 -> v3 | D4 missed `sudo -S` | Non-interactive sudo logs no `TTY=` field | Dropped the TTY requirement |
| v3 -> v3.1 | D4 still missed in logtest | Rule `<regex>` runs on the message after the syslog header is stripped, so `sudo[pid]:` is not there | `(^|:)\s*labtest\s+:` works on both forms |

Biggest lesson: **validate the test event in the source log before blaming the rule**, and keep a sample file for `wazuh-logtest` that includes the edge cases found live (no TTY, approved source with no prior failures, a negative case).

## Coverage gaps (honest limitations)

- Brute force is per source IP; low-and-slow or distributed attempts are missed.
- Watched-user and allowlist values are hard-coded; CDB lists would scale better.
- FIM reports *what* changed, not *who* (no `whodata`/auditd in this lab).
- No detections for: SSH key added to `authorized_keys`, cron/systemd persistence, outbound connections, web attacks.
- Tested against one Ubuntu 24.04 endpoint with OpenSSH; message formats differ on other systems.
