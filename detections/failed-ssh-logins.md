# D1 - Multiple failed SSH logins (brute force)

| Field | Value |
|---|---|
| Detection name | Multiple failed SSH logins from one source |
| Wazuh rule | `100100` (custom), built on `5760` "sshd: authentication failed" |
| Data source | endpoint-01 `journald` (sshd), collected by the Wazuh agent. Same events appear in `/var/log/auth.log` |
| Trigger condition | 3 or more `5760` events with the **same source IP** within **120 seconds** |
| Severity | **Medium** (Wazuh level 10) |
| MITRE ATT&CK | T1110.001 Brute Force: Password Guessing |
| Status | Validated offline (`wazuh-logtest`) and live |

## Rule

```xml
<rule id="100100" level="10" frequency="3" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_srcip />
  <description>Home SOC Lab: 3 or more failed SSH logins from $(srcip) within 2 minutes</description>
  <mitre><id>T1110.001</id></mitre>
  <group>lab_ssh_bruteforce,</group>
</rule>
```

## Why this detection exists

Wazuh already ships rule `5712` "SSHD brute force", but it needs **8 failures in 120 seconds**. A careful attacker, or a person guessing a few likely passwords, stays under that. In this lab the test used 3 to 5 attempts, which `5712` would never see. `100100` lowers the bar to 3 for a small environment where even a handful of failures from one IP is unusual.

## Why the severity is Medium

Failed logins alone do not mean compromise: they are often typos. Three in two minutes from one IP is worth a look but not an emergency. Severity is raised to **High** by D2 only if a success follows.

## Recommended analyst response

1. Identify the source IP and the targeted account(s) from the alert (`data.srcip`, `data.dstuser`).
2. Check whether the source IP is a known admin workstation or server.
3. Search for **any successful login** from the same IP in the following minutes (D2 does this automatically).
4. Check whether the targeted account exists and whether it is privileged.
5. If the source is unknown or external: block it at the host firewall (`ufw deny from <ip>`) or network edge, and consider enabling Wazuh active response (`firewall-drop`) for this rule.
6. If an account was targeted repeatedly: review its password strength, and consider key-only SSH (`PasswordAuthentication no`).

## Test evidence

| Item | Value |
|---|---|
| Test | Scripted with `sshpass` from soc-server, 4 attempts with password `wrong-password` (see `test-data/test-execution-log.md`, test 1R) |
| Source auth.log | 4 x `Failed password for labtest from 192.168.50.10` at 16:31:25, 16:31:30, 16:31:35, 16:31:40 UTC on 2026-12-11 |
| Wazuh alert | `100100` at **2026-12-11 16:31:36 UTC** (3rd failure) |
| Python analyzer | `BRUTE_FORCE` at 16:31:35 UTC (same event; Wazuh time is manager receive time) |
| Screenshots | `screenshots/08-scripted-bruteforce-test.png`, `screenshots/09-live-alerts-after-v2.png`, `screenshots/11-logtest-v3-1-all-pass.png` |

## Investigation of the lab alert

| Question | Answer |
|---|---|
| What happened | 4 failed SSH password attempts against `labtest`, 5 seconds apart |
| When | 2026-12-11 16:31:25 to 16:31:40 UTC; alert 16:31:36 |
| Affected machine | endpoint-01 (192.168.50.20) |
| Account / IP | `labtest` / 192.168.50.10 (soc-server) |
| Evidence | auth.log lines above; Wazuh `5760` x4 then `100100`; also `5503` PAM failures |
| Initial severity | Medium |
| Verdict | **Benign** (authorized, scripted lab test by the lab owner). True positive: the detection worked as designed |
| Containment / remediation (if real) | Block 192.168.50.10 inbound on endpoint-01, review what else that host did, reset `labtest` password, move SSH to key-only |

## False positives and limitations

- A user mistyping a password 3 times in 2 minutes will trigger it. Acceptable in a small lab; in a larger environment raise the threshold or exclude known admin IPs.
- Counts per **source IP**. A distributed attack using many IPs (one attempt each) will not trigger it.
- Only counts `5760` (sshd "Failed password"). On Ubuntu 24.04 every failure also produces a PAM `5503`; counting both would double the count, so they are deliberately not combined.
- Lesson learned: the first manual test produced **no** failed attempts at all (the correct password was entered, then the clipboard pasted it again on right-click). The rule was not broken; the test was. Always confirm the test event exists in the source log before tuning a rule.
