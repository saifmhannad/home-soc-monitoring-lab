# D2 - Successful SSH login after repeated failures

| Field | Value |
|---|---|
| Detection name | Successful SSH login after repeated failures |
| Wazuh rule | `100101` (custom), built on `5715` "sshd: authentication success" + `100100` |
| Data source | endpoint-01 `journald` (sshd) via Wazuh agent |
| Trigger condition | A `5715` success from an IP that triggered `100100` within the previous **300 seconds** |
| Severity | **High** (Wazuh level 12) |
| MITRE ATT&CK | T1110 Brute Force, T1078 Valid Accounts |
| Status | Validated offline and live |

## Rule

```xml
<rule id="100101" level="12" timeframe="300">
  <if_sid>5715</if_sid>
  <if_matched_sid>100100</if_matched_sid>
  <same_srcip />
  <description>Home SOC Lab: successful SSH login for $(dstuser) from $(srcip) after repeated failures</description>
  <mitre><id>T1110</id><id>T1078</id></mitre>
  <group>lab_ssh_success_after_failures,</group>
</rule>
```

## Why this detection exists

Failures alone are noise; a **success right after a burst of failures** from the same IP is the pattern of a guessed password. Built-in rule `40112` does this too, but it only chains off `5712` (8+ failures), so in this lab it would never fire.

## Why the severity is High

It suggests a working credential is now in someone else's hands and they have an interactive session. This is the most important alert in the lab and the subject of the incident report.

## Recommended analyst response

1. Treat as a possible account compromise until proven otherwise.
2. Confirm with the account owner whether they logged in at that time from that IP.
3. Review everything the session did: `sudo` use (D4), new users (D5), file changes (D6), commands in shell history.
4. If not confirmed: kill the session (`pkill -KILL -u <user>`), lock the account (`usermod -L <user>`), block the source IP, reset the password.
5. Hunt for the same source IP on other hosts.

## Test evidence

| Item | Value |
|---|---|
| Test | Same scripted run as D1, then one login with the correct password (test 2R) |
| Source auth.log | `Accepted password for labtest from 192.168.50.10 port 35640` at **16:31:43 UTC** |
| Wazuh alert | `100101` at **2026-12-11 16:31:44 UTC** |
| Python analyzer | `SUCCESS_AFTER_FAILURES` at 16:31:43 UTC |
| Screenshots | `screenshots/09-live-alerts-after-v2.png`, `screenshots/11-logtest-v3-1-all-pass.png` |

## Investigation of the lab alert

| Question | Answer |
|---|---|
| What happened | After 4 failures, `labtest` logged in successfully from the same IP 3 seconds later, then ran `sudo id` |
| When | 2026-12-11 16:31:43 UTC (alert 16:31:44) |
| Affected machine | endpoint-01 (192.168.50.20) |
| Account / IP | `labtest` / 192.168.50.10 |
| Evidence | auth.log failure and success lines; Wazuh `100100` -> `100101`; session closed 16:31:44 |
| Initial severity | High |
| Verdict | **Benign** (authorized lab test). True positive detection |
| Containment / remediation (if real) | See full write-up in `reports/incident-report.md` |

## False positives and limitations

- A real user who mistypes 3 times and then gets it right will trigger it. That is acceptable: it is cheap to confirm with the user, and expensive to miss a real compromise.
- Depends on D1 firing first: inherits D1's per-IP limitation.
- 300 s window: an attacker who waits more than 5 minutes after the failures will not be correlated.
