# D4 - sudo used by the test account

| Field | Value |
|---|---|
| Detection name | Privileged command (sudo) executed by a watched low-privilege account |
| Wazuh rule | `100103` (custom), built on `5402` "Successful sudo to ROOT executed" and `5403` "First time user executed sudo" |
| Data source | endpoint-01 `journald` (sudo) via Wazuh agent |
| Trigger condition | `5402` or `5403` where the sudo message starts with `labtest :` |
| Severity | **Medium** (Wazuh level 7) |
| MITRE ATT&CK | T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching |
| Status | Validated offline and live (after 2 tuning rounds) |

## Rule (v3.1)

```xml
<rule id="100103" level="7">
  <if_sid>5402, 5403</if_sid>
  <regex type="pcre2">(^|:)\s*labtest\s+:</regex>
  <description>Home SOC Lab: sudo command executed by test account labtest</description>
  <mitre><id>T1548.003</id></mitre>
  <group>lab_sudo_test_user,</group>
</rule>
```

## Why this detection exists

Built-in `5402` fires for **every** sudo (16 times during setup alone), at level 3, so a sudo by an account that should not normally need root disappears in the noise. This rule singles out the test account as a stand-in for "service or low-privilege accounts that should not be escalating".

## Why the severity is Medium

The command ran successfully as root, so impact is real. But `labtest` is a member of the `sudo` group by design in this lab, and the commands are visible in the alert, so triage is fast.

## Recommended analyst response

1. Read the command from the alert (`data.command`). Benign (`id`, `ls`) or impactful (`useradd`, editing `/etc/sudoers`, downloading files)?
2. Was the session that ran it legitimate? Check the preceding login (D2, D3).
3. Check whether the account should be in the `sudo` group at all: `getent group sudo`.
4. If not justified: remove it from the group (`gpasswd -d labtest sudo`), lock the account, review what the root command changed (D5, D6).

## Test evidence

| Run | Time (UTC) | sudo type | Result |
|---|---|---|---|
| v1 live | 2026-12-11 16:07:11 | interactive, first ever | logged as `5403`; rule only listened to `5402`, **missed** |
| v2 live | 2026-12-11 16:31:44 | `sudo -S` over SSH, no TTY | regex required `TTY=`, **missed** |
| v3.0 offline | logtest | both | regex anchored on `sudo[pid]:`, **missed** (rule regex runs on the message after the syslog header is stripped) |
| v3.1 offline | logtest | with TTY, without TTY, endpadmin | `100103`, `100103`, not flagged ✅ |
| **v3.1 live** | **2026-12-12 16:35:54** | **`sudo -S id`, no TTY** | **`100103` (level 7)** ✅ |

Screenshots: `screenshots/11-logtest-v3-1-all-pass.png`, `screenshots/12-live-alerts-v3-1-pass.png`.

## Investigation of the lab alert (2026-12-12 16:35:54)

| Question | Answer |
|---|---|
| What happened | `labtest` ran `/usr/bin/id` as root via `sudo -S` in a non-interactive SSH session |
| When | 2026-12-12 16:35:53 UTC (auth.log), alert 16:35:54 |
| Affected machine | endpoint-01 |
| Account / IP | `labtest`; session came from 192.168.50.10 (D3 alert 2 s earlier) |
| Evidence | auth.log `sudo: labtest : PWD=/home/labtest ; USER=root ; COMMAND=/usr/bin/id`; Wazuh `100103` |
| Initial severity | Medium |
| Verdict | **Benign** (authorized lab test; harmless read-only command). True positive |
| Containment / remediation (if real) | Remove `labtest` from `sudo` group, lock account, review session |

## False positives and limitations

- Watches one named account. A real deployment should alert on sudo by any account **not** in an approved admin list (a Wazuh CDB list).
- Does not judge the command. `sudo id` and `sudo rm -rf /` get the same level; a follow-up rule could raise severity for high-risk commands.
- Failed sudo attempts are covered by built-in `5401`, not this rule.
- **Lessons learned:** (1) a user's first sudo is a different built-in rule (`5403`), (2) non-interactive sudo has no `TTY=` field, (3) rule `<regex>` runs on the message after pre-decoding, not the raw syslog line.
