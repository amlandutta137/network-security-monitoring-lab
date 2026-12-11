import pandas as pd, json, struct, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
D = "/mnt/user-data/outputs/SOC_Lab_Project/data"
IMG = "/home/claude/lab"
auth = pd.read_csv(f"{D}/windows_security_log.csv", parse_dates=["timestamp"])
fw = pd.read_csv(f"{D}/firewall_connections.csv", parse_dates=["timestamp"])
dns = pd.read_csv(f"{D}/dns_log.csv", parse_dates=["timestamp"])
assets = pd.read_csv(f"{D}/asset_inventory.csv")
R = {}

# --- Detection 1: brute force (>=5 failures from same source in 5 min)
f = auth[auth.event_id == 4625].sort_values("timestamp")
hits = []
for (src, acc), g in f.groupby(["source_ip", "account"]):
    ts = g.timestamp.tolist()
    for i in range(len(ts)):
        n = sum(1 for x in ts[i:] if (x - ts[i]).total_seconds() <= 300)
        if n >= 5:
            hits.append((src, acc, n)); break
bf = f[f.source_ip == "192.168.10.137"]
succ = auth[(auth.event_id == 4624) & (auth.source_ip == "192.168.10.137")]
R["failed_total"] = int(len(f)); R["normal_failed"] = int(len(f) - len(bf))
R["bf_hits"] = [list(h) for h in hits]
R["bf_failed"] = int(len(bf)); R["bf_first"] = str(bf.timestamp.min()); R["bf_last"] = str(bf.timestamp.max())
R["bf_success"] = str(succ.timestamp.min()); R["bf_target"] = "administrator@FS-01"
R["bf_rate"] = round(len(bf) / ((bf.timestamp.max() - bf.timestamp.min()).total_seconds() / 60), 1)

# --- Detection 2: beaconing (fixed-interval connections to same external dst)
ext = fw[~fw.dst_ip.str.startswith("192.168.")].copy()
common = ext.groupby("dst_ip").size()
beacons = []
for (src, dst, port), g in ext.groupby(["src_ip", "dst_ip", "dst_port"]):
    if len(g) < 20: continue
    d = g.timestamp.sort_values().diff().dt.total_seconds().dropna()
    if d.std() < 5 and d.mean() < 120:
        beacons.append(dict(src=src, dst=dst, port=int(port), count=int(len(g)), mean_s=round(d.mean(), 1), std_s=round(d.std(), 2),
                            first=str(g.timestamp.min()), last=str(g.timestamp.max())))
R["beacons"] = beacons

# --- Detection 3: DNS anomalies
q = dns.copy(); q["len"] = q["query"].str.split(".").str[0].str.len()
sus = q[(q.response == "NXDOMAIN") | (q.len > 12)]
R["dns_sus_count"] = int(len(sus)); R["dns_sus_src"] = sus.src_ip.value_counts().to_dict()
R["dns_c2"] = int((q["query"] == "update-checker.badcdn.invalid").sum())

# --- Detection 4: large outbound transfer
big = ext[ext.bytes_sent > 100_000_000]
R["exfil_count"] = int(len(big)); R["exfil_bytes"] = int(big.bytes_sent.sum()); R["exfil_dst"] = big.dst_ip.unique().tolist()
R["exfil_first"] = str(big.timestamp.min()); R["exfil_last"] = str(big.timestamp.max())
internal = fw[(fw.bytes_sent > 1_000_000_000)]
R["staging_bytes"] = int(internal.bytes_sent.sum()); R["staging_time"] = str(internal.timestamp.min())
R["total_events"] = int(len(auth) + len(fw) + len(dns))
host = assets[assets.ip == "192.168.10.137"].iloc[0]
R["host"] = host.hostname; R["user"] = host.assigned_user
json.dump(R, open("/home/claude/lab/findings.json", "w"), indent=1, default=str)

# --- Charts
plt.rcParams.update({"font.size": 10})
fig, ax = plt.subplots(figsize=(7, 3.2))
a = auth[auth.event_id == 4625].set_index("timestamp").resample("10min").size()
ax.bar(a.index, a.values, width=0.006, color="#c0392b"); ax.set_title("Failed logins (4625) per 10 minutes")
ax.set_ylabel("count"); ax.set_ylim(0, 75); ax.text(0.2, 0.85, "Spike: 87 failures, PC-37 -> FS-01, 02:08-02:14", transform=ax.transAxes, fontsize=9)
fig.autofmt_xdate(); fig.tight_layout(); fig.savefig(f"{IMG}/c1.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(7, 3.2))
b = ext[ext.dst_ip == "203.0.113.77"].set_index("timestamp").resample("10min").size()
ax.plot(b.index, b.values, color="#2c3e50", marker="o", ms=3); ax.set_title("Connections to 203.0.113.77:4444 (every 10 min)")
ax.set_ylabel("connections"); ax.set_ylim(0, 14); ax.text(0.03, 0.88, "Constant beacon: ~1 connection per minute (10 per 10 min)", transform=ax.transAxes, fontsize=9)
fig.autofmt_xdate(); fig.tight_layout(); fig.savefig(f"{IMG}/c2.png", dpi=160); plt.close()

fig, ax = plt.subplots(figsize=(7, 3.2))
top = fw.groupby("src_ip").bytes_sent.sum().sort_values(ascending=False).head(8) / 1e6
cols = ["#c0392b" if i == "192.168.10.137" else "#7f8c8d" for i in top.index]
ax.barh(top.index[::-1], top.values[::-1], color=cols[::-1]); ax.set_xlabel("MB sent"); ax.set_title("Top talkers by bytes sent")
fig.tight_layout(); fig.savefig(f"{IMG}/c3.png", dpi=160); plt.close()
print(json.dumps(R, indent=1, default=str))
