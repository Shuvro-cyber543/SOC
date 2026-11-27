# Detection Rules

The rules are in `modules/threat_detector.py`.

| Rule | Triggers when | Severity |
|---|---|---|
| Brute force | 5+ failed logins from one IP in 5 minutes | High |
| Password spraying | one IP fails on 4+ accounts in 10 minutes | High |
| Compromise | success from an attacking IP during or 15 minutes after the attack | Critical |
| Repeated failures | 3+ failures below the brute-force level | Low (internal) / Medium |
| Distributed attack | 4+ IPs fail on one account in 30 minutes | Medium |
| Off-hours login | external login between 00:00 and 05:00 | Medium |
| Known suspicious IP | IP is in `data/threat_intel.csv` | by confidence |
| Port scan | 15+ ports from one IP in 5 minutes | Medium |
| Large transfer | 50+ MB to one external IP in an hour | High |
| Suspicious port | outbound to ports 1337, 4444, 6667, 31337 | High |
| Sensitive service | allowed external access to Telnet, SMB or RDP | Medium |
| System events | log cleared / malware (Critical), privilege escalation (High), new user, firewall change, security service stopped (Medium) | as listed |

