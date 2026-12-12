# Offline rule validation with wazuh-logtest

Synthetic log lines (no real events) used to validate the SSH and sudo rules before and after each tuning round.

```
sudo /var/ossec/bin/wazuh-logtest < sample.log 2>&1 | grep -E "^\s+(id|description): '"
```

Expected (rules v3):

| # | Line | Expected rule |
|---|---|---|
| 1 | Accepted from 192.168.50.1 (approved admin source) | 100108 (level 3) |
| 2-3 | Failed password from 192.168.50.10 | 5760 |
| 4 | Failed password #3 from 192.168.50.10 | 100100 |
| 5 | Accepted from 192.168.50.10 right after | 100101 |
| 6 | Accepted for endpadmin from 192.168.50.30 | 100102 |
| 7 | labtest sudo with TTY | 100103 |
| 8 | labtest sudo without TTY (non-interactive) | 100103 |
| 9 | endpadmin sudo (negative case) | 5402, NOT 100103 |

History: v2 run (6 lines) passed 6/6 offline (screenshots/07-logtest-validation.png) but live testing exposed two gaps the samples did not cover (approved-source login without prior failures; sudo without TTY). The v3 sample adds those cases plus a negative case.

Result with v3.1 (2026-12-12 16:34 UTC): 9/9 as expected. Screenshot: screenshots/11-logtest-v3-1-all-pass.png
