# Alert Investigations

Every alert raised during the safe tests was investigated using the same checklist: what happened, when, which machine, which account or IP, evidence, initial severity, verdict, and containment. The full write-up for each detection is in its own file under [`../detections/`](../detections/); the most serious chain is written up as a full incident in [`incident-report.md`](incident-report.md).

All times UTC. Machine is **endpoint-01 (192.168.50.20)** unless noted. Verdict for every alert: **benign, authorized lab test (true positive)**. "If real" gives the containment that would apply in production.

| # | Alert (rule) | When | Account / IP | What happened | Evidence | Initial severity | Verdict | Containment if real |
|---|---|---|---|---|---|---|---|---|
| 1 | New user created (`100104`) | 2026-12-11 16:04:31 | `labtest` created by `endpadmin` (SSH from 192.168.50.1) | Test account created with `adduser` | auth.log `useradd[...]: new user: name=labtest, UID=1001`; sudo line `COMMAND=/usr/sbin/adduser` | Medium | Benign (test setup) | Lock + review account; investigate creator |
| 2 | Critical file modified (`100106`) x many | 2026-12-11 16:04 - 16:08 | `endpadmin` | `/etc/passwd`, `shadow`, `group`, `gshadow` changed by account management | Wazuh FIM `550` checksum changes; matching `useradd`/`usermod`/`userdel` lines | High | Benign: explained by #1, #3, #4 | Diff against backup, look for UID 0 / sudoers entries |
| 3 | New user created (`100104`) | 2026-12-11 16:07:42 | `tempuser` created by `endpadmin` | `useradd -m -s /bin/bash tempuser` | auth.log `new user: name=tempuser, UID=1002` | Medium | Benign | Lock/remove account |
| 4 | User deleted (`100105`) | 2026-12-11 16:07:47 | `tempuser` deleted by `endpadmin` | `userdel -r tempuser` | auth.log `userdel[20986]: delete user 'tempuser'` | Low | Benign | Confirm removal was expected |
| 5 | Lab file modified (`100107`) | 2026-12-11 16:07:52 | `endpadmin` via `sudo tee -a` | One harmless line appended to `/opt/soc-lab/fim-test.txt` | FIM diff; auth.log `COMMAND=/usr/bin/tee -a /opt/soc-lab/fim-test.txt` | Medium | Benign | Restore file, identify writer |
| 6 | Failed SSH logins (`100100`) | 2026-12-11 16:31:36 | `labtest` / 192.168.50.10 | 4 wrong passwords in 15 s | 4x `Failed password` lines 16:31:25-16:31:40 | Medium | Benign (scripted test 1R) | Block source IP, check for success |
| 7 | Success after failures (`100101`) | 2026-12-11 16:31:44 | `labtest` / 192.168.50.10 | Correct password 3 s after #6, then `sudo id`, disconnect | `Accepted password ... port 35640`; sudo line; session 14 | **High** | Benign (test 2R). **See incident report** | Kill session, lock account, block IP, reset password |
| 8 | Unusual login source (`100102`) | 2026-12-12 16:35:52 | `labtest` / 192.168.50.10 | Login from the SIEM server, not the admin host | `Accepted password for labtest from 192.168.50.10 port 56296` | Medium | Benign (test 6F) | Investigate source host; restrict SSH sources |
| 9 | sudo by test user (`100103`) | 2026-12-12 16:35:54 | `labtest` | `sudo -S id`, no TTY | `sudo: labtest : PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id` | Medium | Benign (test 3F) | Remove from sudo group, review session |
| 10 | Approved login (`100108`, informational) | 2026-12-12 16:36:18, 16:36:30 | `labtest` / 192.168.50.1 | Login from the admin host | `Accepted password ... from 192.168.50.1` | Low | Expected; no action | None |

## False positives found during testing (and fixed)

| Alert | When | Problem | Fix |
|---|---|---|---|
| `100102` (v1) | 2026-12-11 16:06:23 | Flagged a login from the **approved** host 192.168.50.1 | Rule v3 uses literal `match` / `negate` |
| `100102` (v2) | 2026-12-11 16:28:20, 16:30:16 | Same false positive after first fix | Same as above; confirmed fixed live 2026-12-12 16:36 |

## False negatives found during testing (and fixed)

| Expected alert | When | Why it was missed | Fix |
|---|---|---|---|
| `100100`/`100101` | 2026-12-11 ~16:06 | Test never produced failed logins (verified in the endpoint journal) | Re-ran as a scripted test |
| `100103` | 2026-12-11 16:07:11 | First-ever sudo logs as `5403` | `if_sid 5402, 5403` |
| `100102` | 2026-12-11 16:10:31 | v1 `srcip` negation misbehaved | v3 |
| `100103` | 2026-12-11 16:31:44 | No `TTY=` in non-interactive sudo | v3 / v3.1 regex |
