import random, csv, struct, datetime as dt, os
random.seed(42)
OUT = "/mnt/user-data/outputs/SOC_Lab_Project/data"
os.makedirs(OUT, exist_ok=True)

DAY = dt.datetime(2026, 11, 18)
NAMES = ["aarav","priya","rohan","sneha","arjun","ananya","vikram","meera","kabir","isha",
         "rahul","pooja","sourav","riya","amit","neha","debasis","tania","suman","koyel"]
users, pcs = [], []
for i in range(1, 51):
    n = NAMES[(i-1) % len(NAMES)]
    sur = ["sen","das","roy","ghosh","paul"][(i-1)//10]
    users.append(f"{n}.{sur}")
    pcs.append({"host": f"PC-{i:02d}", "ip": f"192.168.10.{100+i}", "user": f"{n}.{sur}"})
SERVER = {"host": "FS-01", "ip": "192.168.10.5"}
DC = {"host": "DC-01", "ip": "192.168.10.2"}
ATT_PC = pcs[36]                       # PC-37
ATT_IP = ATT_PC["ip"]
C2_IP, C2_DOMAIN = "203.0.113.77", "update-checker.badcdn.invalid"
EXFIL_IP = "198.51.100.23"
t = lambda h, m=0, s=0: DAY + dt.timedelta(hours=h, minutes=m, seconds=s)
fmt = lambda x: x.strftime("%Y-%m-%d %H:%M:%S")

# ---------- 1. Windows Security log (4624 success / 4625 failed) ----------
auth = []
for p in pcs:                                  # normal working-hours logins
    for _ in range(random.randint(1, 3)):
        ts = t(random.randint(9, 17), random.randint(0, 59), random.randint(0, 59))
        auth.append([fmt(ts), 4624, p["host"], p["ip"], p["user"], "Interactive", "Success"])
    if random.random() < 0.3:                  # normal typo: 1 failed attempt
        ts = t(random.randint(9, 17), random.randint(0, 59), random.randint(0, 59))
        auth.append([fmt(ts), 4625, p["host"], p["ip"], p["user"], "Interactive", "Failed"])
# ATTACK 1: brute force from PC-37 against admin on FS-01, 02:08-02:14
start = t(2, 8, 3)
for i in range(87):
    ts = start + dt.timedelta(seconds=i * 4 + random.randint(0, 2))
    auth.append([fmt(ts), 4625, SERVER["host"], ATT_IP, "administrator", "Network", "Failed"])
auth.append([fmt(t(2, 14, 21)), 4624, SERVER["host"], ATT_IP, "administrator", "Network", "Success"])
auth.append([fmt(t(2, 15, 40)), 4672, SERVER["host"], ATT_IP, "administrator", "Network", "Special privileges assigned"])
auth.sort(key=lambda r: r[0])
with open(f"{OUT}/windows_security_log.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["timestamp","event_id","target_host","source_ip","account","logon_type","result"]); w.writerows(auth)

# ---------- 2. Firewall / network connection log ----------
fw = []
web = ["142.250.77.14", "151.101.1.69", "13.107.42.14", "104.18.32.7", "52.96.108.2"]
for p in pcs:                                  # normal traffic
    for _ in range(random.randint(8, 15)):
        ts = t(random.randint(9, 18), random.randint(0, 59), random.randint(0, 59))
        port = random.choice([443, 443, 443, 80])
        fw.append([fmt(ts), p["ip"], random.choice(web), port, "TCP", random.randint(2000, 90000), "ALLOW"])
    ts = t(random.randint(9, 17), random.randint(0, 59)); fw.append([fmt(ts), p["ip"], SERVER["ip"], 445, "TCP", random.randint(5000, 400000), "ALLOW"])
# ATTACK 2: beaconing from PC-37 every 60s to C2 on port 4444, 02:20-05:20
b = t(2, 20, 0)
while b < t(5, 20):
    fw.append([fmt(b + dt.timedelta(seconds=random.randint(-2, 2))), ATT_IP, C2_IP, 4444, "TCP", random.randint(180, 260), "ALLOW"])
    b += dt.timedelta(seconds=60)
# ATTACK 3: data staging from FS-01 and exfil upload to external IP
fw.append([fmt(t(3, 5, 10)), SERVER["ip"], ATT_IP, 445, "TCP", 1_850_000_000, "ALLOW"])
for k in range(6):
    fw.append([fmt(t(3, 30 + k * 3, 0)), ATT_IP, EXFIL_IP, 443, "TCP", 280_000_000 + random.randint(0, 20_000_000), "ALLOW"])
fw.sort(key=lambda r: r[0])
with open(f"{OUT}/firewall_connections.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["timestamp","src_ip","dst_ip","dst_port","protocol","bytes_sent","action"]); w.writerows(fw)

# ---------- 3. DNS log ----------
dns = []
sites = ["google.com","microsoft.com","office.com","github.com","linkedin.com","news.example.com"]
for p in pcs:
    for _ in range(random.randint(10, 20)):
        ts = t(random.randint(9, 18), random.randint(0, 59), random.randint(0, 59))
        dns.append([fmt(ts), p["ip"], random.choice(sites), "A", "NOERROR"])
for i in range(40):                            # DNS to C2 domain + random-looking names
    ts = t(2, 18, 0) + dt.timedelta(minutes=i * 5)
    dns.append([fmt(ts), ATT_IP, C2_DOMAIN, "A", "NOERROR"])
    rnd = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(14, 22)))
    dns.append([fmt(ts + dt.timedelta(seconds=30)), ATT_IP, f"{rnd}.badcdn.invalid", "TXT", "NXDOMAIN"])
dns.sort(key=lambda r: r[0])
with open(f"{OUT}/dns_log.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["timestamp","src_ip","query","type","response"]); w.writerows(dns)

# ---------- 4. Asset inventory ----------
with open(f"{OUT}/asset_inventory.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["hostname","ip","assigned_user","role"])
    w.writerow([DC["host"], DC["ip"], "-", "Domain Controller"]); w.writerow([SERVER["host"], SERVER["ip"], "-", "File Server"])
    for p in pcs: w.writerow([p["host"], p["ip"], p["user"], "Workstation"])

# ---------- 5. PCAP (hand-built, opens in Wireshark) ----------
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
def ip(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), random.randint(1, 65535), 0x4000, 64, proto, 0,
                    bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload
def eth(src_ip, dst_ip, l3):
    mac = lambda ipx: b"\x02\x00" + bytes(map(int, ipx.split(".")))
    return mac(dst_ip) + mac(src_ip) + b"\x08\x00" + l3
def tcp(sp, dp, flags, data=b"", seq=1000):
    return struct.pack("!HHIIBBHHH", sp, dp, seq, 0, 0x50, flags, 8192, 0, 0) + data
def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
def dnsq(name, qtype):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)

pk = []
base = DAY.replace(hour=2, minute=0).timestamp()
for i in range(30):                            # some normal browsing
    p = random.choice(pcs)
    pk.append((base + i * 3, eth(p["ip"], "142.250.77.14", ip(p["ip"], "142.250.77.14", 6, tcp(50000 + i, 443, 0x18, b"GET / HTTP/1.1\r\n\r\n")))))
for i in range(60):                            # brute-force SMB attempts (many SYNs to 445)
    ts = base + 480 + i * 4
    pk.append((ts, eth(ATT_IP, SERVER["ip"], ip(ATT_IP, SERVER["ip"], 6, tcp(49152 + i, 445, 0x02)))))
    pk.append((ts + 0.01, eth(SERVER["ip"], ATT_IP, ip(SERVER["ip"], ATT_IP, 6, tcp(445, 49152 + i, 0x12)))))
for i in range(60):                            # C2 beaconing every 60s to :4444
    ts = base + 1200 + i * 60
    pk.append((ts, eth(ATT_IP, C2_IP, ip(ATT_IP, C2_IP, 6, tcp(52000, 4444, 0x18, b"BEACON|PC-37|ID=7f3a|OK", seq=i * 30)))))
    pk.append((ts + 0.05, eth(C2_IP, ATT_IP, ip(C2_IP, ATT_IP, 6, tcp(4444, 52000, 0x18, b"SLEEP|60", seq=i * 10)))))
for i in range(20):                            # suspicious DNS
    ts = base + 1080 + i * 300
    rnd = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(18))
    for nm, qt in ((C2_DOMAIN, 1), (f"{rnd}.badcdn.invalid", 16)):
        pk.append((ts, eth(ATT_IP, "192.168.10.2", ip(ATT_IP, "192.168.10.2", 17, udp(53000 + i, 53, dnsq(nm, qt))))))
pk.sort(key=lambda x: x[0])
with open(f"{OUT}/office_capture.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, data in pk:
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)) + data)
print("done", len(auth), len(fw), len(dns), len(pk))
