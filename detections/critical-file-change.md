# D6 - Changes to important system files (file integrity monitoring)

| Field | Value |
|---|---|
| Detection name | Critical identity / privilege / SSH config file modified; lab test file modified |
| Wazuh rules | `100106` and `100107`, both on built-in `550` "Integrity checksum changed" |
| Data source | Wazuh **syscheck** (FIM) on endpoint-01, real-time mode |
| Trigger condition | `100106`: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers` or `/etc/ssh/sshd_config` modified. `100107`: anything under `/opt/soc-lab/` modified |
| Severity | `100106` **High** (level 12). `100107` **Medium** (level 7) |
| MITRE ATT&CK | T1098 Account Manipulation; T1565.001 Stored Data Manipulation |
| Status | Validated live on first run |

## Agent configuration (endpoint-01 `/var/ossec/etc/ossec.conf`)

The default config only scanned `/etc` every 12 hours. Added:

```xml
<ossec_config>
  <syscheck>
    <directories realtime="yes" check_all="yes">/etc</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes">/opt/soc-lab</directories>
  </syscheck>
</ossec_config>
```

`report_changes` (which copies file contents to show a diff) is deliberately **off for `/etc`**: otherwise password hashes from `/etc/shadow` could end up inside alerts and the indexer.

## Rules

```xml
<rule id="100106" level="12">
  <if_sid>550</if_sid>
  <regex type="pcre2">File '/etc/(passwd|shadow|group|gshadow|sudoers|ssh/sshd_config)' modified</regex>
  <description>Home SOC Lab: critical system file modified</description>
  <mitre><id>T1098</id><id>T1565.001</id></mitre>
  <group>lab_critical_file_change,</group>
</rule>

<rule id="100107" level="7">
  <if_sid>550</if_sid>
  <regex type="pcre2">File '/opt/soc-lab/</regex>
  <description>Home SOC Lab: monitored lab test file modified</description>
  <mitre><id>T1565.001</id></mitre>
  <group>lab_fim_test,</group>
</rule>
```

## Why this detection exists

These files control who can log in, who is root, and how SSH works. Changing them is how attackers add backdoor accounts, grant themselves sudo, or enable root login. FIM catches the change even if the attacker avoids tools like `useradd` that leave log lines.

## Why the severity is High

A change here directly alters authentication or privilege on the host. Built-in `550` treats every file the same (level 7); these six files deserve more.

## Recommended analyst response

1. Which file, when, and (from the alert) old vs new hash, size, owner, permissions.
2. Correlate with the same minute: a `useradd`/`usermod`/`passwd` (D5) or a `sudo` command editing the file explains it.
3. If there is no matching admin action: diff the file against a known-good copy or backup; look for new UID 0 accounts (`awk -F: '$3==0' /etc/passwd`), new sudoers entries, `PermitRootLogin yes`.
4. Restore from backup and investigate how the change was made.

## Test evidence

| Time (UTC) | Action | Alert |
|---|---|---|
| 2026-12-11 16:04 - 16:08 | `adduser labtest`, `usermod -aG sudo labtest`, `useradd tempuser`, `userdel tempuser` | `100106` x **18** (passwd, shadow, group, gshadow touched by each) ✅ |
| 2026-12-11 16:07:52 | appended one harmless line to `/opt/soc-lab/fim-test.txt` | `100107` x1, with diff ✅ |

Screenshots: `screenshots/setup/11-fim-realtime-enabled.png`, `screenshots/setup/17-tempuser-and-fim-test.png`, `screenshots/06-threat-hunting-overview.png`.

## Investigation of the lab alert (fim-test.txt, 16:07:52)

| Question | Answer |
|---|---|
| What happened | One line `harmless lab change Fri Dec 11 04:07:52 PM UTC 2026` appended to `/opt/soc-lab/fim-test.txt` |
| When | 2026-12-11 16:07:52 UTC |
| Affected machine | endpoint-01 |
| Account / IP | `endpadmin` via `sudo tee -a` (auth.log sudo line at 16:07:52), SSH session from 192.168.50.1 |
| Evidence | Wazuh `550` -> `100107` with checksum change and diff; auth.log `COMMAND=/usr/bin/tee -a /opt/soc-lab/fim-test.txt` |
| Initial severity | Medium |
| Verdict | **Benign** (authorized lab test). True positive |
| Containment / remediation (if real) | Restore file from backup, find the process/user that wrote it |

## False positives and limitations

- **Noisy during legitimate admin work**: one `useradd` changes four files, so 4 alerts per account change (18 during the test window). Acceptable for a high-value signal; mitigations would be a maintenance window or grouping alerts per minute.
- FIM says **what** changed, not **who**. For "who", enable Wazuh `whodata` (needs auditd) or correlate with sudo logs as done above.
- Real-time mode uses inotify; very large directories can exhaust watch limits. Kept to `/etc` and one small lab folder.
- `/etc/ssh/sshd_config` and `/etc/sudoers` are covered by the rule but were not changed in testing.
