# Lab Architecture

![Network diagram](network-diagram.png)

> All testing in this lab is **authorized and local**. Every VM is owned and operated by the lab owner, runs on the owner's own Windows PC, and sits on an isolated VirtualBox NAT Network. No public systems, employer, university or third-party devices were scanned, attacked or monitored.

## Virtual machines

| VM | Purpose | OS | IP | vCPU | RAM | Disk | Key software |
|---|---|---|---|---|---|---|---|
| **soc-server** | SIEM: collects, analyses and displays security events | Ubuntu Server 24.04 LTS (installed from 24.04.3 ISO, updated to 24.04.5, kernel 6.8.0-155) | 192.168.50.10 | 4 | 8 GB | 50 GB | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard, Filebeat), OpenSSH, sshpass (test tool) |
| **endpoint-01** | Monitored Linux endpoint, target of the safe tests | Ubuntu Server 24.04 LTS (24.04.3 ISO, updated to 24.04.5) | 192.168.50.20 | 2 | 2 GB | 20 GB | Wazuh agent 4.14.11 (`apt-mark hold`), OpenSSH server |
| kali *(optional)* | Reserved for authorized attack simulation | Kali 2026.1 VirtualBox image | 192.168.50.30 | 2 | 2 GB | - | Not used: the scripted tests ran from soc-server instead |

Host: Windows 11, Intel i9-9900K (8C/16T, VT-x enabled), 32 GB RAM, Oracle VirtualBox **7.2.8 r173730**.

## IP addressing

| Item | Value |
|---|---|
| Network type | VirtualBox **NAT Network** named `soclab` |
| Subnet | `192.168.50.0/24` |
| Gateway | `192.168.50.1` (VirtualBox NAT engine) |
| DHCP | **Disabled**: every VM has a static IP set in the Ubuntu installer |
| DNS (in VMs) | 8.8.8.8, 1.1.1.1 |
| IPv6 | Disabled on the NAT Network |

## Ports and flows

| From | To | Port | Purpose |
|---|---|---|---|
| endpoint-01 | soc-server | 1514/tcp | Wazuh agent events |
| endpoint-01 | soc-server | 1515/tcp | Wazuh agent enrolment |
| Windows host | soc-server | 127.0.0.1:2222 -> 22/tcp | Admin SSH (copy/paste, scp) |
| Windows host | endpoint-01 | 127.0.0.1:2223 -> 22/tcp | Admin SSH, copying auth.log |
| Windows host | soc-server | 127.0.0.1:8443 -> 443/tcp | Wazuh dashboard in the browser |
| soc-server | endpoint-01 | 22/tcp | Authorized, scripted test logins |
| all VMs | internet | outbound via NAT | apt updates, Wazuh packages |

Traffic from the Windows host enters the network through the NAT gateway, so the VMs see it with source address **192.168.50.1**. That address is the "approved admin source" in detection D3.

## Isolation and safety controls

| Control | How |
|---|---|
| No LAN exposure | NAT Network only; no bridged or host-only adapter on lab VMs. Other devices on the home Wi-Fi cannot reach the VMs |
| No internet inbound | NAT gives outbound only; nothing on the internet can initiate a connection to a VM |
| Port forwards on loopback | All three forwards are bound to `127.0.0.1`, so only the host PC itself can use them |
| Separate from other VMs | Pre-existing Metasploitable VMs on the host are **not** attached to `soclab` |
| Lab-only credentials | Unique passwords used nowhere else; stored only in a git-ignored local file, never committed |
| Test account | `labtest` exists only for the tests; harmless commands only (`id`, `whoami`); no malware, persistence or destructive commands |
| Sensitive data in alerts | FIM `report_changes` is off for `/etc`, so `/etc/shadow` contents never reach alerts |
| Version pinning | Agent held at 4.14.11 so an update cannot make it newer than the manager |

**Host firewall:** `ufw` was left at the Ubuntu default (inactive) on both VMs; isolation relies on the network design above. Enabling `ufw` with only 22, 443, 1514 and 1515 allowed from `192.168.50.0/24` is listed as a future improvement.

## Rebuild notes

Step-by-step setup is in the main [README](../README.md#setup-instructions). The only lab-specific values to change for another environment are the subnet and the approved admin IP in `detections/wazuh/home_soc_lab_rules.xml` (rules 100102/100108).

The diagram is generated from [`draw_network_diagram.py`](draw_network_diagram.py) (Python + cairocffi), so it can be edited and re-rendered:

```bash
pip install cairocffi
python3 architecture/draw_network_diagram.py architecture/network-diagram.png
```
