# Detection Rules

Each rule is shown as plain logic, a Splunk SPL query (for use if you load the CSVs into a SIEM), and what to look for.
The lab results in this project were computed with Python; the SPL below is the equivalent SIEM logic.

## 1. Brute force (T1110.001)
Logic: 5 or more failed logins (Event 4625) from one source within 5 minutes.
```
index=lab source="windows_security_log.csv" event_id=4625
| bin _time span=5m
| stats count by _time, source_ip, account
| where count >= 5
```
Result in lab: 192.168.10.137 against administrator, 76 failures in one 5-minute window (87 in total).

## 2. Success after many failures (T1078)
Logic: a 4624 success from a source that just produced many 4625 failures.
```
index=lab source="windows_security_log.csv" (event_id=4625 OR event_id=4624)
| stats count(eval(event_id=4625)) as failed count(eval(event_id=4624)) as success by source_ip, account
| where failed >= 5 AND success >= 1
```

## 3. Beaconing (T1095)
Logic: many connections from one host to one external IP at a near-constant interval.
```
index=lab source="firewall_connections.csv" NOT dst_ip=192.168.*
| sort 0 _time
| streamstats current=f last(_time) as prev by src_ip, dst_ip
| eval delta=_time-prev
| stats count avg(delta) as avg_s stdev(delta) as sd_s by src_ip, dst_ip, dst_port
| where count > 20 AND sd_s < 5
```
Result in lab: 192.168.10.137 to 203.0.113.77:4444, average 60 s, standard deviation under 2 s.

## 4. DNS anomaly (T1568.002)
Logic: NXDOMAIN responses or very long random labels.
```
index=lab source="dns_log.csv"
| eval label=mvindex(split(query,"."),0)
| where response="NXDOMAIN" OR len(label) > 12
| stats count by src_ip
```

## 5. Large outbound transfer (T1048)
```
index=lab source="firewall_connections.csv" NOT dst_ip=192.168.*
| where bytes_sent > 100000000
| stats sum(bytes_sent) as total by src_ip, dst_ip
```

## Wireshark filters (office_capture.pcap)
| Purpose | Display filter |
|---|---|
| All traffic of the suspect host | `ip.addr == 192.168.10.137` |
| Brute-force SMB attempts | `tcp.dstport == 445 && tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| C2 beacons | `tcp.port == 4444` |
| Beacon content | right click a packet, Follow, TCP Stream |
| Suspicious DNS | `dns.qry.name contains "badcdn"` |
| Conversations view | Statistics, Conversations, IPv4 tab, sort by Packets |
