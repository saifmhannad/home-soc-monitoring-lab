# D3 - SSH login from an unusual internal IP

| Field | Value |
|---|---|
| Detection name | Successful SSH login from an IP that is not the approved admin source |
| Wazuh rules | `100102` (alert) and `100108` (approved-source baseline), both built on `5715` |
| Data source | endpoint-01 `journald` (sshd) via Wazuh agent |
| Trigger condition | `5715` success where the message does **not** contain `from 192.168.50.1 port` |
| Severity | **Medium** (Wazuh level 8). Approved-source logins are logged at level 3 (Low) |
| MITRE ATT&CK | T1021.004 Remote Services: SSH |
| Status | Validated offline and live (after 2 tuning rounds) |

## Rules (v3.1)

```xml
<rule id="100108" level="3">
  <if_sid>5715</if_sid>
  <match>from 192.168.50.1 port</match>
  <description>Home SOC Lab: SSH login for $(dstuser) from approved admin source $(srcip)</description>
  <group>lab_approved_login_source,</group>
</rule>

<rule id="100102" level="8">
  <if_sid>5715</if_sid>
  <match negate="yes">from 192.168.50.1 port</match>
  <description>Home SOC Lab: SSH login for $(dstuser) from unusual internal IP $(srcip) (approved admin source is 192.168.50.1)</description>
  <mitre><id>T1021.004</id></mitre>
  <group>lab_unusual_login_source,</group>
</rule>
```

`192.168.50.1` is the VirtualBox NAT gateway: every SSH session from the Windows admin host arrives through the port forward with that source address (confirmed by sshd's "Last login ... from 192.168.50.1").

## Why this detection exists

In this lab, SSH to the endpoint should only come from the admin host. A login from another internal machine (here the SIEM server itself) is lateral movement until explained.

## Why the severity is Medium

The login succeeded with valid credentials and comes from inside the lab, so it may be legitimate (an admin using a jump host). It needs a quick check, not an incident.

## Recommended analyst response

1. Identify the source host (`192.168.50.10` = soc-server, `.30` = Kali).
2. Ask: should that host ever SSH to endpoint-01? Who was logged into the source at the time?
3. Review the session's actions on the endpoint (sudo, file changes).
4. If unexpected: treat the **source** host as possibly compromised too, and investigate it.
5. Hardening: restrict SSH with `AllowUsers user@192.168.50.1` in `sshd_config` or a host firewall rule.

## Test evidence

| Run | Time (UTC) | Source | Result |
|---|---|---|---|
| v1 live | 2026-12-11 16:06:23 | 192.168.50.1 | `100102` **fired wrongly** (false positive) |
| v1 live | 2026-12-11 16:10:31 | 192.168.50.10 | only `5715`, **missed** (false negative) |
| v2 live | 2026-12-11 16:28:20, 16:30:16 | 192.168.50.1 | `100102` still fired wrongly |
| v3.1 offline | logtest | .1 / .30 | `100108` / `100102` correct |
| **v3.1 live** | **2026-12-12 16:35:52** | **192.168.50.10** | **`100102` (level 8)** ✅ |
| **v3.1 live** | **2026-12-12 16:36:18, 16:36:30** | **192.168.50.1** | **`100108` (level 3), no alert** ✅ |

Screenshots: `screenshots/12-live-alerts-v3-1-pass.png`, `screenshots/11-logtest-v3-1-all-pass.png`.

## Investigation of the lab alert (2026-12-12 16:35:52)

| Question | Answer |
|---|---|
| What happened | `labtest` logged into endpoint-01 over SSH from soc-server, ran `whoami` and `sudo id`, disconnected after 1 second |
| When | 2026-12-12 16:35:52 UTC |
| Affected machine | endpoint-01 (192.168.50.20) |
| Account / IP | `labtest` / 192.168.50.10 |
| Evidence | auth.log `Accepted password for labtest from 192.168.50.10 port 56296`; Wazuh `100102`, then `100103` at 16:35:54 |
| Initial severity | Medium |
| Verdict | **Benign** (authorized lab test). True positive |
| Containment / remediation (if real) | Investigate soc-server for the origin of the session; restrict SSH sources with `AllowUsers` / firewall |

## False positives and limitations

- Any new legitimate admin workstation will alert until it is added to the allowlist.
- The allowlist is a literal string match, maintained by hand in the rule. For more than a few IPs, a Wazuh CDB list would scale better.
- **Tuning history:** v1 used `<srcip>!192.168.50.1</srcip>` and v2 used an allowlist rule with `<srcip>192.168.50.1</srcip>`. Both behaved unexpectedly in live tests (flagging the approved host). v3 switched to `<match>` / `<match negate="yes">` on the literal log text, so the two rules are mutually exclusive whatever order Wazuh evaluates them in.
