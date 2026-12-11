# Network Security Monitoring & Threat Detection Lab

A SOC analyst exercise: investigate a simulated office network (50 workstations, 1 file server, 1 domain controller) where one machine brute-forces an admin account, beacons to a command-and-control server and exfiltrates data.

> **Disclaimer:** The data is synthetic and generated for training. All hosts, users and IPs are fictional (external IPs use reserved documentation ranges, domains use `.invalid`).

## What I did
1. Monitored network activity across Windows Security logs, firewall logs, DNS logs and a packet capture (1,873 log events, 310 packets).
2. Identified suspicious behaviour with five detection rules (brute force, success after failures, beaconing, DNS anomaly, large upload).
3. Investigated the host PC-37 (192.168.10.137), built a timeline and extracted IOCs.
4. Mapped the activity to MITRE ATT&CK.
5. Wrote an incident report with severity, impact and recommendations.

## Key findings
| Finding | Evidence |
|---|---|
| Brute force | 87 failed logins (Event 4625) in under 6 minutes, PC-37 to administrator@FS-01 |
| Account compromised | Successful logon 02:14:21, privileges assigned 02:15:40 |
| C2 beaconing | 180 connections to 203.0.113.77:4444, one per minute for 3 hours |
| DNS abuse | 80 suspicious queries, random subdomains returning NXDOMAIN |
| Data exfiltration | 1.85 GB staged from FS-01, then 1.73 GB uploaded to 198.51.100.23 |

Severity: **Critical**.

## Contents
| File | Description |
|---|---|
| `Incident_Report_IR-2026-001.docx` | Full incident report |
| `Dashboard.html` | Visual summary (open in any browser) |
| `IOC_List.csv` | Indicators of compromise |
| `Detection_Rules.md` | Detection logic, SIEM queries, Wireshark filters |
| `data/` | Logs and `office_capture.pcap` (open in Wireshark) |
| `scripts/` | Python used to generate the dataset and run the analysis |
| `screenshots/` | My Wireshark analysis of the capture |

## Skills demonstrated
Log analysis, network traffic analysis, threat detection, incident investigation, IOC extraction, MITRE ATT&CK mapping, incident reporting, Wireshark, Windows Event IDs (4624, 4625, 4672).
