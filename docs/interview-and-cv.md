# Interview explanation and CV bullets

## Two-minute explanation

*About 320 words, a little over 2 minutes at a normal pace (drop the last sentence of "What alerts" if you need to be quicker). Each paragraph answers one of the usual questions.*

**What did you build?**
I built a small Security Operations Center at home. It's two Ubuntu servers in VirtualBox on an isolated network: one runs Wazuh as the SIEM, the other is a monitored endpoint with the Wazuh agent on it.

**Why did you build it?**
I'm going for SOC analyst roles, and I wanted to actually do the full loop myself, from collecting logs to detecting, investigating and writing it up, instead of just reading about it.

**What logs did you collect?**
SSH logins and logouts, sudo commands, user creation and deletion through journald, plus real-time file integrity monitoring on `/etc`, so changes to files like `/etc/passwd` or `sudoers` show up instantly.

**What alerts did you detect?**
I wrote nine custom Wazuh rules covering six scenarios: failed SSH logins, a successful login right after failures, a login from an unusual internal IP, sudo by a test account, new users, and changes to critical files. Each one is mapped to MITRE ATT&CK. The interesting bit is that Wazuh's built-in brute-force rule needs eight failures, so my four-attempt test would have been completely missed without the custom rules.

**How did you investigate them?**
For the main one, a brute force that ended in a successful login and a sudo to root, I built a timeline from the raw auth log and the Wazuh alerts, pulled out the IOCs, judged the severity, and wrote a full incident report with containment and recovery steps. I also wrote a Python script that analyses the same log independently, and it matched Wazuh to the second.

**What was difficult?**
The tuning. My first test run only caught five of eight alerts. One test hadn't actually generated any failed logins, and the sudo rule missed non-interactive sudo. I fixed it in three rounds and tested every fix offline with `wazuh-logtest` before going live.

**What would you improve next?**
Switch SSH to keys only, turn on Wazuh active response to auto-block brute force, and add a Windows endpoint with Sysmon.

### Short version (30 seconds)

> I built a home SOC with Wazuh and two Ubuntu VMs on an isolated network. I wrote nine custom detection rules mapped to MITRE, tested them with safe scripted attacks, and caught a brute force that the default rules would have missed. I investigated it end to end and wrote an incident report, and I built a Python log analyzer with 43 unit tests that confirmed Wazuh's timeline independently.

### Likely follow-up questions

| Question | Answer in one line |
|---|---|
| Why Wazuh? | Free, widely used, and it covers log analysis, FIM and MITRE mapping in one stack, which fits a home lab. |
| What's a false positive you hit? | My "unusual IP" rule flagged my own admin PC. I rewrote the allowlist logic and proved the fix live. |
| Why not count the PAM failures too? | Each failed SSH attempt logs both an sshd and a PAM event, so counting both would double the count. |
| How do you know the tests were valid? | I checked the endpoint's own auth log before trusting or blaming any alert. That's how I found the invalid first test. |
| How is it isolated? | NAT Network only, no bridged adapter, and port forwards bound to 127.0.0.1, so nothing on my Wi-Fi or the internet can reach it. |
| What would you do if this was real? | Kill the session, lock the account, block the IP, check for persistence, reset the password, then move SSH to keys only. |

## CV bullets

- Built an isolated home SOC lab (VirtualBox, Ubuntu Server 24.04, Wazuh 4.14 SIEM) with a static-IP NAT network and loopback-only access, collecting SSH, sudo and account-management logs plus real-time file integrity monitoring from a monitored endpoint.
- Engineered 9 custom Wazuh detection rules mapped to MITRE ATT&CK (brute force, success after failures, unusual login source, privilege use, account creation, critical file changes), validated with `wazuh-logtest` and live tests; caught a 4-attempt brute force that the default ruleset (8-attempt threshold) missed, and fixed 3 false negatives and 1 false positive across 3 tuning rounds.
- Investigated the resulting alerts and wrote a full incident report (timeline, IOCs, severity, containment, recovery, lessons learned), and developed a Python auth-log analyzer with 43 unit tests whose findings matched the SIEM timeline to within one second.

**One-line version** (for a projects section):
*Home SOC Monitoring Lab: Wazuh SIEM, 9 custom MITRE-mapped detections, incident report, and a tested Python log analyzer.* (github.com/saifmhannad/home-soc-monitoring-lab)
