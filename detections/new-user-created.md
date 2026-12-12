# D5 - New local user created (and user deleted)

| Field | Value |
|---|---|
| Detection name | New local user account created / local user deleted |
| Wazuh rules | `100104` on built-in `5902` "New user added to the system"; `100105` on built-in `5903` "Group (or user) deleted" |
| Data source | endpoint-01 `journald` (`useradd`, `userdel`) via Wazuh agent |
| Trigger condition | any `5902` (create) or `5903` (delete) event |
| Severity | Create: **Medium** (level 10). Delete: **Low** (level 6) |
| MITRE ATT&CK | T1136.001 Create Account: Local Account; T1531 Account Access Removal |
| Status | Validated live on first run (no tuning needed) |

## Rules

```xml
<rule id="100104" level="10">
  <if_sid>5902</if_sid>
  <description>Home SOC Lab: new local user account created on endpoint</description>
  <mitre><id>T1136.001</id></mitre>
  <group>lab_new_user,</group>
</rule>

<rule id="100105" level="6">
  <if_sid>5903</if_sid>
  <description>Home SOC Lab: local user or group deleted on endpoint</description>
  <mitre><id>T1531</id></mitre>
  <group>lab_user_deleted,</group>
</rule>
```

## Why this detection exists

Creating a local account is a classic persistence step after a compromise. On a server, accounts change rarely, so every creation is worth a look. Deletion is lower risk, but attackers also delete accounts to cover tracks or lock admins out.

## Why the severity is Medium (create) / Low (delete)

Account creation needs root, so it means someone already has elevated access; the built-in level 8 is raised to 10. Deletion is usually routine cleanup, so it is kept low.

## Recommended analyst response

1. Find **who** created the account: the matching `sudo` line (`COMMAND=/usr/sbin/useradd ...`) gives the admin account and TTY.
2. Check for a change ticket or a known reason.
3. Inspect the new account: groups (`id <user>`), shell, home directory, `~/.ssh/authorized_keys`.
4. If unauthorized: lock it (`usermod -L`), then remove it once evidence is collected, and investigate the admin account that created it.
5. For deletions: confirm the account was expected to be removed; check for lost access.

## Test evidence

| Time (UTC) | Event | Alert |
|---|---|---|
| 2026-12-11 16:04:31 | `useradd`: new user `labtest` (via `adduser`, by `endpadmin`) | `100104` ✅ |
| 2026-12-11 16:07:42 | `useradd -m -s /bin/bash tempuser` by `endpadmin` | `100104` ✅ |
| 2026-12-11 16:07:47 | `userdel -r tempuser` by `endpadmin` | `100105` ✅ |

Each also produced several `100106` critical-file alerts (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` modified), which corroborate the account change.
Screenshots: `screenshots/setup/13-labtest-created.png`, `screenshots/setup/17-tempuser-and-fim-test.png`, `screenshots/06-threat-hunting-overview.png`.

## Investigation of the lab alert (tempuser, 16:07:42)

| Question | Answer |
|---|---|
| What happened | Local account `tempuser` (UID 1002) was created with a home directory and bash shell, then deleted 5 s later |
| When | 2026-12-11 16:07:42 (create) and 16:07:47 (delete) UTC |
| Affected machine | endpoint-01 |
| Account / IP | Created by `endpadmin` via sudo on `pts/0` (SSH session from 192.168.50.1) |
| Evidence | auth.log: `sudo: endpadmin : ... COMMAND=/usr/sbin/useradd -m -s /bin/bash tempuser`, `useradd[20974]: new user: name=tempuser, UID=1002`, `userdel[20986]: delete user 'tempuser'`; Wazuh `100104`, `100105`, `100106` |
| Initial severity | Medium |
| Verdict | **Benign** (authorized lab test by the lab owner). True positive |
| Containment / remediation (if real) | Lock/remove the account, investigate `endpadmin`'s session and source host |

## False positives and limitations

- Package installs create **system** accounts (the `wazuh` user was created at 15:46:19 when the agent installed). These will alert too. A refinement could lower severity for UIDs below 1000.
- Only sees `useradd`/`userdel`. Editing `/etc/passwd` directly bypasses them, which is why D6 (file integrity on `/etc/passwd`) is the backstop.
