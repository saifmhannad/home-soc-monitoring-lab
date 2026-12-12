# Home SOC Monitoring Lab

A small, isolated **Security Operations Center** built at home with VirtualBox and **Wazuh 4.14.11**. It collects security logs from a monitored Ubuntu server, detects suspicious activity with **9 custom detection rules**, and documents the investigation of each alert in a professional **incident report**. It also includes a **Python log analyzer with 43 unit tests**.

Everything was generated with **safe, authorized test activity on my own VMs**. Every result in this repo comes from real logs and screenshots of the running lab.

![Architecture](architecture/network-diagram.png)

---

## Contents

- [Project overview](#project-overview)
- [Skills demonstrated](#skills-demonstrated)
- [Lab architecture](#lab-architecture)
- [Setup instructions](#setup-instructions)
- [Test scenarios](#test-scenarios)
- [Detection results](#detection-results)
- [Investigation and incident report](#investigation-and-incident-report)
- [Python log analyzer](#python-log-analyzer)
- [Screenshots](#screenshots)
- [Limitations](#limitations)
- [Ethical-use statement](#ethical-use-statement)
- [Future improvements](#future-improvements)
- [Repository structure](#repository-structure)

---

## Project overview

| | |
|---|---|
| **Goal** | Practise the full SOC analyst loop: collect logs, generate events, detect, investigate, report |
| **SIEM** | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard) on Ubuntu Server 24.04 |
| **Monitored endpoint** | Ubuntu Server 24.04 with the Wazuh agent, journald log collection and real-time file integrity monitoring |
| **Detections** | 6 detections / 9 custom Wazuh rules, mapped to MITRE ATT&CK, validated offline (`wazuh-logtest`) and live |
| **Tests** | Failed SSH logins, success after failures, login from an unusual IP, sudo by a test user, user creation and deletion, file integrity change |
| **Analysis** | One full incident report (HSOC-2026-001), plus a per-alert investigation table |
| **Code** | `auth_log_analyzer.py` (standard library only) + 43 unit tests, cross-checked against Wazuh |

**Headline result:** a scripted password-guessing test (4 failures, then the right password, then `sudo`) was caught by the custom rules. The **built-in Wazuh rules alone would have missed it**, because their brute-force rule needs 8 failures. Two independent tools (Wazuh and the Python analyzer) put the attack at the same second.

## Skills demonstrated

- **Virtualisation and networking:** VirtualBox NAT Network, static IP plan, loopback-only port forwarding, isolation design
- **Linux administration:** Ubuntu Server install and hardening basics, SSH, sudo, user management, journald and `/var/log/auth.log`
- **SIEM deployment:** Wazuh manager, indexer and dashboard install, agent enrolment, version pinning
- **Log collection:** SSH logins and logouts, sudo, account changes, real-time FIM on `/etc`
- **Detection engineering:** custom Wazuh rules (frequency, correlation, negation, PCRE2), MITRE ATT&CK mapping, severity rationale
- **Detection testing and tuning:** offline validation with `wazuh-logtest`, live testing, three documented tuning rounds fixing false positives and false negatives
- **Incident response:** timeline building, IOC extraction, severity justification, containment, eradication, recovery, lessons learned
- **Python:** log parsing for two timestamp formats, sliding-window detection, input validation, error handling, JSON output, `unittest`
- **Documentation and OPSEC:** reproducible setup guide, evidence-based write-ups, secrets kept out of git

## Lab architecture

Full details: [`architecture/README.md`](architecture/README.md)

| VM | Role | OS | IP | Resources |
|---|---|---|---|---|
| soc-server | Wazuh 4.14.11 manager + indexer + dashboard | Ubuntu Server 24.04 LTS | 192.168.50.10 | 4 vCPU, 8 GB, 50 GB |
| endpoint-01 | Monitored endpoint, Wazuh agent 4.14.11 | Ubuntu Server 24.04 LTS | 192.168.50.20 | 2 vCPU, 2 GB, 20 GB |
| kali *(optional, unused)* | Reserved for authorized testing | Kali 2026.1 | 192.168.50.30 | - |

- **Network:** VirtualBox NAT Network `soclab`, `192.168.50.0/24`, gateway `192.168.50.1`, DHCP off, IPv6 off
- **Host:** Windows 11, i9-9900K, 32 GB RAM, VirtualBox 7.2.8
- **Isolation:** no bridged adapter, no inbound from the LAN or internet, port forwards bound to `127.0.0.1` only (`2222` SSH soc-server, `2223` SSH endpoint, `8443` dashboard)
- **Statement:** all testing was authorized and local, on VMs I own, inside this isolated network

### Log collection

| Log type | Source on endpoint-01 | Wazuh rules seen | Evidence |
|---|---|---|---|
| Successful SSH logins | journald (sshd) | 5715 | `screenshots/12-live-alerts-v3-1-pass.png` |
| Failed SSH logins | journald (sshd, PAM) | 5760, 5503 | `screenshots/09-live-alerts-after-v2.png` |
| User logins and logouts | journald (pam_unix session, systemd-logind) | 5501 session opened, 5502 session closed | `screenshots/setup/20-alerts-labtest-raw.png` |
| Sudo activity | journald (sudo) | 5402, 5403 | `screenshots/setup/20-alerts-labtest-raw.png` |
| User and group management | journald (useradd, userdel, usermod, passwd) | 5901, 5902, 5903, 5904, 5555, 2947 | `screenshots/setup/20-alerts-labtest-raw.png` |
| System authentication log | `/var/log/auth.log` (same events, copied for offline analysis) | n/a (Python analyzer) | `test-data/sample_auth.log` |
| File integrity | Wazuh syscheck, real-time on `/etc`, `/opt/soc-lab` | 550 (checksum changed) | `screenshots/setup/11-fim-realtime-enabled.png` |
| Web server logs | *not built* (optional in the brief) | - | see Limitations |

All of it is **searchable** in the dashboard (Threat Hunting > Events, DQL, e.g. `rule.id:5715 and agent.name:endpoint-01`) and in `/var/ossec/logs/alerts/alerts.json` on soc-server.

## Setup instructions

These are the exact steps used to build the lab. Allow about 3 hours. Each step says where to run its commands.

### 0. Requirements

- 64-bit PC with **16 GB RAM or more** (Wazuh alone wants 8 GB) and about 80 GB free disk
- CPU virtualisation enabled: Task Manager, then Performance, then CPU should show **Virtualization: Enabled**
- [Oracle VirtualBox 7.x](https://www.virtualbox.org/)
- [Ubuntu Server 24.04 LTS ISO](https://releases.ubuntu.com/24.04/) (`ubuntu-24.04.x-live-server-amd64.iso`). Use 24.04 rather than 26.04: Wazuh 4.x officially lists 24.04.

### 1. Create the isolated network (VirtualBox)

**File > Tools > Network Manager > NAT Networks > Create**, then **Properties**:

| Setting | Value |
|---|---|
| Name | `soclab` |
| IPv4 Prefix | `192.168.50.0/24` |
| Enable DHCP | **off** |
| Enable IPv6 | off |

On the **Port Forwarding** tab (IPv4), add:

| Name | Protocol | Host IP | Host Port | Guest IP | Guest Port |
|---|---|---|---|---|---|
| ssh-soc | TCP | 127.0.0.1 | 2222 | 192.168.50.10 | 22 |
| wazuh-dash | TCP | 127.0.0.1 | 8443 | 192.168.50.10 | 443 |
| ssh-endpoint | TCP | 127.0.0.1 | 2223 | 192.168.50.20 | 22 |

### 2. Create the two VMs

**Machine > New**, attach the Ubuntu ISO, OS version **Ubuntu 24.04 LTS (64-bit)**, and **untick "Proceed with Unattended Installation"**.

| | soc-server | endpoint-01 |
|---|---|---|
| Memory / CPUs | 8192 MB / 4 | 2048 MB / 2 |
| Disk | 50 GB (dynamic) | 20 GB (dynamic) |

Then **Settings > Network > Adapter 1 > Attached to: NAT Network, Name: soclab** for both.

### 3. Install Ubuntu Server (both VMs)

Start the VM, choose **Try or Install Ubuntu Server**, and use the keyboard (Tab, arrows, Space, Enter):

1. Language English, **Continue without updating**, keyboard English (US), **Ubuntu Server** (not minimized)
2. **Network:** select `enp0s3`, then **Edit IPv4**, then **Manual**:
   - Subnet `192.168.50.0/24`
   - Address `192.168.50.10` (server) or `192.168.50.20` (endpoint)
   - Gateway `192.168.50.1`
   - Name servers `8.8.8.8,1.1.1.1`
   - ("autoconfiguration failed" before this step is expected, because DHCP is off)
3. Mirror: wait for "This mirror location passed tests" (proves internet works)
4. Storage: **Use an entire disk**, **untick "Set up this disk as an LVM group"** (otherwise only about half the disk is used)
5. Profile: server name `soc-server` / `endpoint-01`, your own admin username and a **lab-only password**
6. Skip Ubuntu Pro, **tick Install OpenSSH server**, no snaps
7. Reboot Now, press Enter at "remove the installation medium"

> **Tip:** if the VM grabs your mouse and you have no Right Ctrl key, change the host key in **File > Preferences > Input > Virtual Machine > Host Key Combo** (this lab used Ctrl+Alt).

From now on, use SSH from Windows PowerShell so copy and paste work:

```powershell
ssh <admin>@127.0.0.1 -p 2222   # soc-server
ssh <admin>@127.0.0.1 -p 2223   # endpoint-01
```

On **both** VMs:

```bash
ip a                              # check 192.168.50.10 / .20 on enp0s3
ping -c 3 google.com              # check internet
sudo apt update && sudo apt upgrade -y
```

### 4. Install Wazuh (soc-server)

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
sudo reboot
```

It takes about 10 minutes. **Copy the `admin` password from the Summary at the end** and store it outside the repo. To print it again later:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Open **https://127.0.0.1:8443** in the host browser, accept the self-signed certificate warning, and log in as `admin`.

### 5. Install the Wazuh agent (endpoint-01)

```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo WAZUH_MANAGER="192.168.50.10" WAZUH_AGENT_NAME="endpoint-01" apt install -y wazuh-agent=4.14.11-1
sudo apt-mark hold wazuh-agent          # agent must never be newer than the manager
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Check: dashboard **Agents management > Summary** shows `endpoint-01` **Active**.

### 6. Turn on real-time file integrity monitoring (endpoint-01)

Log collection needs no change: on Ubuntu 24.04 the agent already reads **journald**, which contains sshd logins and logouts, sudo and useradd. Do **not** also add `/var/log/auth.log`, or every event will be duplicated.

FIM only scans `/etc` every 12 hours by default. Make it real-time:

```bash
sudo mkdir -p /opt/soc-lab
echo "baseline file for FIM test" | sudo tee /opt/soc-lab/fim-test.txt
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<'EOF'

<!-- Home SOC Lab: real-time file integrity monitoring -->
<ossec_config>
  <syscheck>
    <directories realtime="yes" check_all="yes">/etc</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes">/opt/soc-lab</directories>
  </syscheck>
</ossec_config>
EOF
sudo systemctl restart wazuh-agent
sudo grep -i "real-time" /var/ossec/logs/ossec.log | tail -3   # expect "Real-time file integrity monitoring started"
```

`report_changes` stays **off** for `/etc` so `/etc/shadow` contents never land in alerts.

### 7. Deploy the custom detection rules (soc-server)

From **Windows**, in the repo folder:

```powershell
scp -P 2222 detections\wazuh\home_soc_lab_rules.xml detections\wazuh\logtest\sample.log <admin>@127.0.0.1:/tmp/
```

On **soc-server**:

```bash
sudo cp /tmp/home_soc_lab_rules.xml /var/ossec/etc/rules/home_soc_lab_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/home_soc_lab_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-logtest < /tmp/sample.log 2>&1 | grep -E "^\s+(id|description): '"
```

Expected rule IDs, in order: `100108, 5760, 5760, 100100, 100101, 100102, 100103, 100103, 5403`. If your admin host is not `192.168.50.1`, change it in rules `100102`/`100108`.

### 8. Create the test account (endpoint-01)

```bash
sudo adduser --gecos "" labtest        # choose a lab-only password
sudo usermod -aG sudo labtest
```

Then run the [test scenarios](#test-scenarios) below.

### 9. See the alerts

**Dashboard:** Threat intelligence > Threat Hunting > Events, last 1 hour, search:

```
rule.id:(100100 or 100101 or 100102 or 100103 or 100104 or 100105 or 100106 or 100107)
```

**Command line (soc-server):**

```bash
sudo python3 -c "
import json
for l in open('/var/ossec/logs/alerts/alerts.json'):
    a=json.loads(l); r=a['rule']
    if r['id'].startswith('1001'):
        print(a['timestamp'][:19], r['id'], r['level'], r['description'][:90])
"
```

### Common problems seen while building this

| Symptom | Cause / fix |
|---|---|
| VM "freezes" the PC | It grabbed mouse and keyboard. Press the host key; set one your keyboard has |
| "autoconfiguration failed" on the network screen | Expected, because DHCP is off. Set the static IPv4 |
| Only half of the disk used | Untick LVM in the installer |
| Long pasted command does nothing / mangled | PowerShell mangles long multi-line pastes with `\`. Write to a file, or `scp` the file |
| Server commands typed in the Windows tab fail | Check the prompt: `PS C:\>` is Windows, `user@soc-server:~$` is the server |
| Failed-login test did not alert | Check the endpoint log first: `sudo journalctl --since "<time>" \| grep sshd`. Right-click in PowerShell **pastes the clipboard**, which may be the real password |

## Test scenarios

All tests are harmless and run only against the lab endpoint. Full log with exact times: [`test-data/test-execution-log.md`](test-data/test-execution-log.md).

| # | Scenario | How (endpoint-01 unless noted) | Expected detection |
|---|---|---|---|
| 1 | 3 to 5 failed SSH logins | From soc-server: `for i in 1 2 3 4; do sshpass -p 'wrong-password' ssh -o PubkeyAuthentication=no labtest@192.168.50.20 true; sleep 2; done` | D1 `100100` |
| 2 | One successful login | Right after test 1, from soc-server: `sshpass -p '<labtest password>' ssh -o PubkeyAuthentication=no labtest@192.168.50.20 'whoami'` | D2 `100101` |
| 3 | One sudo command | In a labtest session: `sudo id` | D4 `100103` |
| 4 | Create and delete a test user | `sudo useradd -m -s /bin/bash tempuser; sleep 5; sudo userdel -r tempuser` | D5 `100104`, `100105`; D6 `100106` |
| 5 | Harmless file-integrity change | `echo "harmless lab change $(date -u)" \| sudo tee -a /opt/soc-lab/fim-test.txt` | D6 `100107` |
| 6 | Login from an unusual internal IP | From soc-server: `ssh labtest@192.168.50.20` | D3 `100102` |
| - | Normal admin login (negative test) | From Windows: `ssh labtest@127.0.0.1 -p 2223 whoami` | `100108` only (level 3, not an alert) |

`sshpass` (`sudo apt install -y sshpass` on soc-server) types the password for the scripted tests. It is used only inside the lab. No real passwords, personal data, malware, persistence or destructive commands were used.

## Detection results

Full documentation for each detection: [`detections/`](detections/README.md)

| # | Detection | Rule | Data source | Severity | MITRE | Live test |
|---|---|---|---|---|---|---|
| D1 | [Multiple failed SSH logins](detections/failed-ssh-logins.md) | 100100 | journald / sshd | Medium (10) | T1110.001 | ✅ 2026-12-11 16:31:36 |
| D2 | [Success after repeated failures](detections/ssh-success-after-failures.md) | 100101 | journald / sshd | High (12) | T1110, T1078 | ✅ 2026-12-11 16:31:44 |
| D3 | [Login from unusual internal IP](detections/unusual-login-source.md) | 100102 (+100108) | journald / sshd | Medium (8) | T1021.004 | ✅ 2026-12-12 16:35:52 |
| D4 | [sudo by test user](detections/suspicious-sudo-use.md) | 100103 | journald / sudo | Medium (7) | T1548.003 | ✅ 2026-12-12 16:35:54 |
| D5 | [New user created / deleted](detections/new-user-created.md) | 100104, 100105 | journald / useradd, userdel | Medium (10) / Low (6) | T1136.001, T1531 | ✅ 2026-12-11 16:04:31, 16:07:42, 16:07:47 |
| D6 | [Critical system file changed](detections/critical-file-change.md) | 100106, 100107 | Wazuh FIM (real-time) | High (12) / Medium (7) | T1098, T1565.001 | ✅ 18 events + 16:07:52 |

Each detection doc covers: name, data source, trigger condition, severity and why, why the event matters, recommended analyst response, test evidence, the investigation of the lab alert, and false positives and limitations.

**Tuning story (the most useful part):** the first test run caught only 5 of 8 expected alerts. Investigation found one **invalid test** (no failed logins were ever logged), two **false negatives** (first-time sudo is a different rule; non-interactive sudo has no `TTY=`), and a **false positive** (the approved admin host was being flagged). Three tuning rounds (v1, v2, v3.1), each validated with `wazuh-logtest`, fixed all of them. History: [`detections/README.md`](detections/README.md#tuning-history-what-went-wrong-and-how-it-was-fixed).

## Investigation and incident report

- **[Incident report HSOC-2026-001](reports/incident-report.md):** SSH password guessing, then a successful login, then sudo to root on endpoint-01 (2026-12-11 16:31 UTC). Executive summary, timeline, affected asset, IOCs, evidence, analysis, severity justification, containment, eradication and recovery, lessons learned, and preventive recommendations.
- **[Alert investigations](reports/alert-investigations.md):** every alert from the tests, with what, when, machine, account or IP, evidence, severity, verdict and containment, plus the false positives and false negatives found and fixed.

## Python log analyzer

[`scripts/auth_log_analyzer.py`](scripts/README.md) reads a copied `auth.log` and reports failed logins by IP and by user, the time of each event, accounts with repeated failures, and threshold alerts (brute force, success after failures, unusual source IP, watched-user sudo, new user). It handles Ubuntu 24.04's RFC 3339 timestamps **and** classic syslog, validates input, and never crashes on bad lines.

```bash
python3 scripts/auth_log_analyzer.py test-data/sample_auth.log --allow-ip 192.168.50.1 --watch-user labtest
python3 -m unittest discover -s tests -v      # 43 tests
```

```
  [MEDIUM  ] 2026-12-11 16:31:35  BRUTE_FORCE: 3 failed SSH logins from 192.168.50.10 within 120s (last target user: labtest)
  [HIGH    ] 2026-12-11 16:31:43  SUCCESS_AFTER_FAILURES: successful SSH login for labtest from 192.168.50.10 after a brute-force alert from the same IP
```

Wazuh raised the same two alerts at 16:31:36 and 16:31:44. Example input and output: [`test-data/`](test-data/). No external libraries are needed ([`requirements.txt`](requirements.txt)).

## Screenshots

| | |
|---|---|
| **Isolated NAT network** `soclab`, DHCP off ![](screenshots/01-nat-network.png) | **Wazuh dashboard** first login ![](screenshots/02-wazuh-dashboard-first-login.png) |
| **Agent running** on endpoint-01 ![](screenshots/03-wazuh-agent-running.png) | **Agent active** in the dashboard ![](screenshots/04-agent-active-dashboard.png) |
| **Custom rules loaded** (syntax check passed) ![](screenshots/05-custom-rules-loaded.png) | **Threat Hunting** after tests, MITRE techniques from custom rules ![](screenshots/06-threat-hunting-overview.png) |
| **Scripted brute-force test** (password redacted) ![](screenshots/08-scripted-bruteforce-test.png) | **Live alerts:** `100100` then `100101` from 192.168.50.10 ![](screenshots/09-live-alerts-after-v2.png) |
| **`wazuh-logtest` 9/9** with rules v3.1 ![](screenshots/11-logtest-v3-1-all-pass.png) | **Live v3.1:** unusual IP, sudo, approved logins ![](screenshots/12-live-alerts-v3-1-pass.png) |
| **Searchable:** DQL query `rule.id:(100100 or ...)` in Threat Hunting returns the 23 custom alerts ![](screenshots/13-searchable-custom-alerts.png) | **Raw evidence:** every `labtest` alert with rule ID and original log line (session opened/closed, sudo, useradd) ![](screenshots/setup/20-alerts-labtest-raw.png) |

Setup screenshots (VM settings, static IPs, port forwarding, FIM, test steps) are in [`screenshots/setup/`](screenshots/setup/).

## Limitations

- **Small scale:** one monitored endpoint and one SIEM; detections are tuned for a quiet lab (low thresholds would be noisy on an internet-facing server).
- **Hard-coded values:** the approved admin IP and watched user are in the rules; CDB lists would scale better.
- **Per-IP brute force only:** low-and-slow or distributed guessing would be missed.
- **FIM shows what changed, not who:** `whodata`/auditd was not set up; the "who" came from correlating sudo logs.
- **Noisy critical-file alerts:** each legitimate `useradd` produces about 4 `100106` alerts.
- **Self-generated attacks:** all tests are known, simple and scripted; no real adversary tooling was used, by design.
- **No host firewall:** `ufw` was left at the Ubuntu default (inactive); isolation relies on the network design.
- **Kali VM not used:** tests ran from soc-server, so "attacker" and SIEM share a host.
- **No web server:** the optional web-log scenario was not built.

## Ethical-use statement

This project was built and tested **only** inside an isolated home lab, on virtual machines I own and control, on a private VirtualBox NAT network with no inbound access from my LAN or the internet. No public systems, employer, university or third-party devices were scanned, attacked or monitored. All "attack" activity was simple, scripted, authorized test traffic against my own lab endpoint. No real passwords, personal data, malware, persistence techniques or destructive commands were used. Lab passwords were unique, used nowhere else, and are not stored in this repository. Do not use these techniques against systems you do not own or do not have written permission to test.

## Future improvements

- Disable SSH password authentication and switch to keys plus `AllowUsers` source restrictions (the fix recommended in the incident report)
- Enable Wazuh **active response** (`firewall-drop`) on rule 100100, and `ufw` on both VMs
- Replace hard-coded allowlists with **CDB lists**
- Add `whodata` (auditd) so FIM shows which user and process changed a file
- More detections: new `authorized_keys`, cron and systemd persistence, outbound connections, web attacks (nginx + Wazuh web rules)
- Use the Kali VM for broader authorized tests (e.g. Hydra against the lab endpoint only)
- Add a Windows endpoint with Sysmon
- Send high-severity alerts to email or Slack
- Run the Python analyzer's tests automatically with GitHub Actions

## Repository structure

```text
home-soc-monitoring-lab/
├── README.md                         <- you are here
├── architecture/
│   ├── network-diagram.png
│   ├── draw_network_diagram.py       <- regenerates the diagram
│   └── README.md                     <- VMs, versions, IPs, ports, isolation
├── detections/
│   ├── README.md                     <- index, deployment, tuning history
│   ├── failed-ssh-logins.md          <- D1
│   ├── ssh-success-after-failures.md <- D2
│   ├── unusual-login-source.md       <- D3
│   ├── suspicious-sudo-use.md        <- D4
│   ├── new-user-created.md           <- D5
│   ├── critical-file-change.md       <- D6
│   └── wazuh/
│       ├── home_soc_lab_rules.xml    <- current rules (v3.1)
│       ├── home_soc_lab_rules.v1.xml, .v2.xml
│       └── logtest/                  <- sample logs + expected results
├── reports/
│   ├── incident-report.md            <- HSOC-2026-001
│   └── alert-investigations.md
├── scripts/
│   ├── auth_log_analyzer.py
│   └── README.md
├── tests/
│   └── test_auth_log_analyzer.py     <- 43 tests
├── test-data/
│   ├── test-execution-log.md         <- every test with UTC times
│   ├── sample_auth.log               <- real excerpt from endpoint-01
│   ├── sample_output.txt / .json
│   └── test_results.txt
├── screenshots/                      <- 13 evidence screenshots + setup/
├── docs/
│   └── interview-and-cv.md
├── requirements.txt
└── LICENSE
```

---

*Built by Saif Mhannad, final-year Computer Science (Cyber Security) student, University of Wollongong in Dubai. December 2026.*
