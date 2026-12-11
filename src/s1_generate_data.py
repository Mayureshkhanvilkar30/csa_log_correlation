"""
STEP 1 - Generate a NOISY synthetic dataset of three separate log sources.

Outputs (data/raw/):
    firewall.log   - text syslog lines from two firewalls, local time IST (UTC+05:30), two formats
    auth.jsonl     - JSON lines from the identity provider, mixed timestamp formats and key names
    web_access.log - Apache "vhost_combined" lines from two web servers in different time zones
and the answer key (data/ground_truth/incidents.csv), which is used ONLY for evaluation.

Injected attack scenarios (11 incidents):
    A. Brute force -> successful login -> web exploitation -> data exfiltration
    B. Port scan -> unauthenticated web exploitation (directory brute force, SQLi, XSS, traversal)
    C. Credential stuffing (one IP, many accounts) -> use of a compromised account
    D. Account takeover: clean login from a foreign IP at night -> bulk data export
    E. Low-and-slow brute force (few failures per window, hard to see)

Injected noise: mixed time zones and formats, missing year, schema drift, username variants,
missing fields, exact duplicates, malformed lines, IPv4-mapped IPv6 addresses, URL encoding,
a web server with a 75 s clock skew, and benign look-alikes (forgotten passwords, internet
scanners, a search crawler and an internal health monitor).
"""
import json
import random
from datetime import timedelta

import numpy as np
import pandas as pd

from config import RAW, ROOT, SEED, START_UTC, DAYS, SERVERS

rng = random.Random(SEED)
np.random.seed(SEED)

T0 = pd.Timestamp(START_UTC).to_pydatetime()
T_END = T0 + timedelta(days=DAYS)
IST = timedelta(hours=5, minutes=30)
EST = timedelta(hours=-5)
WEB02_SKEW = timedelta(seconds=75)      # web02's clock runs 75 s fast (unknown to the analyst)

FW, AUTH, WEB = [], [], []

# ----------------------------------------------------------------------------- helpers
FIRST = ["amit", "priya", "rahul", "sneha", "vikram", "anita", "rohan", "kavya", "arjun", "neha",
         "sanjay", "pooja", "karan", "divya", "manish", "isha", "nikhil", "meera", "suresh", "tanvi",
         "john", "sara", "li", "omar", "elena", "david", "fatima", "kenji", "maria", "paul"]
LAST = ["sharma", "patel", "iyer", "khan", "desai", "rao", "joshi", "nair", "gupta", "mehta",
        "singh", "das", "kulkarni", "shah", "verma"]


def pub_ip():
    while True:
        a = rng.randint(11, 223)
        if a not in (10, 127, 169, 172, 192):
            return f"{a}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def fw(ts, src, dst, dpt, action="ALLOW", nbytes=None, proto="TCP"):
    if nbytes is None:
        nbytes = 0 if action == "DENY" else rng.randint(400, 60_000)
    FW.append(dict(ts=ts, src=src, spt=rng.randint(1024, 65535), dst=dst, dpt=dpt,
                   action=action, proto=proto, bytes=nbytes))


def auth(ts, user, ip, service, ok, geo="IN", method="password"):
    AUTH.append(dict(ts=ts, user=user, ip=ip, service=service, ok=ok, geo=geo, method=method))


UA_NORMAL = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0",
             "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/17.4",
             "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0",
             "Mozilla/5.0 (Linux; Android 14) Mobile Chrome/130.0"]


def web(ts, ip, user, path, status=200, nbytes=None, method="GET", ua=None):
    if nbytes is None:
        nbytes = rng.randint(300, 40_000) if status < 400 else rng.randint(150, 900)
    WEB.append(dict(ts=ts, ip=ip, user=user or "-", path=path, status=status, bytes=nbytes,
                    method=method, ua=ua or rng.choice(UA_NORMAL)))


def jitter(ts, lo=1, hi=20):
    return ts + timedelta(seconds=rng.uniform(lo, hi))


PUBLIC_PAGES = ["/", "/index.html", "/about", "/products", "/products?id=12", "/products?id=7",
                "/contact", "/blog", "/blog/post-3", "/careers", "/static/app.js",
                "/static/style.css", "/images/logo.png", "/faq", "/pricing"]
APP_PAGES = ["/dashboard", "/account", "/api/profile", "/api/orders?page=1", "/api/orders?page=2",
             "/reports", "/reports/view?id=4", "/settings", "/messages", "/api/notifications",
             "/static/app.js", "/search?q=invoice", "/search?q=meeting+notes"]

# ----------------------------------------------------------------------------- entities
users = sorted({f"{rng.choice(FIRST)}.{rng.choice(LAST)}" for _ in range(80)})[:55]
ADMINS = set(users[:6])
user_ip = {u: f"10.20.{rng.randint(0, 15)}.{rng.randint(2, 250)}" for u in users}
remote = {u: pub_ip() for u in users if rng.random() < 0.3}      # people who also work from home (VPN)


def biz_time(day):
    """Random time inside (mostly) Indian office hours, returned in UTC."""
    hour_ist = min(max(np.random.normal(12.5, 2.6), 7.5), 22.5)
    return T0 + timedelta(days=day, hours=hour_ist) - IST + timedelta(seconds=rng.randint(0, 59))


# ----------------------------------------------------------------------------- benign activity
for day in range(DAYS):
    for u in users:
        if rng.random() < 0.08:            # on leave
            continue
        n_sessions = 1 + np.random.poisson(1.2)
        forgot_pw_today = rng.random() < 0.04
        for s in range(n_sessions):
            t = biz_time(day)
            use_vpn = u in remote and rng.random() < 0.35
            ip = remote[u] if use_vpn else user_ip[u]
            service = "vpn" if use_vpn else ("ssh" if u in ADMINS and rng.random() < 0.3 else "webportal")
            dport = {"vpn": 443, "ssh": 22, "webportal": 443}[service]
            dst = {"vpn": SERVERS["vpn"], "ssh": SERVERS["ssh"], "webportal": SERVERS["web"]}[service]
            # typo or forgotten password -> benign failures (look-alikes for brute force)
            n_fail = 0
            if forgot_pw_today and s == 0:
                n_fail = rng.randint(5, 11)
            elif rng.random() < 0.08:
                n_fail = rng.randint(1, 2)
            for _ in range(n_fail):
                fw(t, ip, dst, dport)
                auth(t, u, ip, service, False)
                t = jitter(t, 4, 40)
            fw(t, ip, dst, dport)
            auth(t, u, ip, service, True)
            if service == "ssh":
                fw(jitter(t), ip, SERVERS["ssh"], 22, nbytes=rng.randint(2_000, 300_000))
                continue
            # browse the web application
            fw(jitter(t), ip, SERVERS["web"], 443, nbytes=rng.randint(5_000, 400_000))
            for _ in range(rng.randint(4, 22)):
                t = jitter(t, 5, 150)
                st = rng.choices([200, 304, 404, 500], [0.86, 0.09, 0.04, 0.01])[0]
                web(t, ip, u, rng.choice(APP_PAGES), st, method=rng.choices(["GET", "POST"], [0.85, 0.15])[0])

# anonymous internet visitors to the public site
for _ in range(420):
    ip = pub_ip()
    for _ in range(rng.randint(1, 3)):
        t = T0 + timedelta(seconds=rng.uniform(0, DAYS * 86400))
        fw(t, ip, SERVERS["web"], 443)
        for _ in range(rng.randint(2, 14)):
            t = jitter(t, 3, 90)
            web(t, ip, None, rng.choice(PUBLIC_PAGES), rng.choices([200, 304, 404], [0.88, 0.07, 0.05])[0])

# background internet scanners (blocked, a handful of ports each) - benign noise
for _ in range(160):
    ip = pub_ip()
    t = T0 + timedelta(seconds=rng.uniform(0, DAYS * 86400))
    for _ in range(rng.randint(1, 6)):
        fw(jitter(t, 0.2, 4), ip, rng.choice(list(SERVERS.values())),
           rng.choice([23, 25, 445, 3389, 8080, 5900, 1433, 3306, 6379]), "DENY")

# a search crawler: lots of 200s and many unique paths (benign but unusual)
for _ in range(2):
    ip = pub_ip()
    for day in range(DAYS):
        t = T0 + timedelta(days=day, hours=rng.uniform(0, 20))
        fw(t, ip, SERVERS["web"], 443, nbytes=rng.randint(100_000, 2_000_000))
        for i in range(rng.randint(120, 220)):
            t = jitter(t, 1, 6)
            web(t, ip, None, rng.choice(PUBLIC_PAGES) + f"?ref={i}", 200, ua="SearchBot/2.1 (+crawler)")

# internal health monitor: hits /health every 2 minutes
mon_ip = "10.0.5.5"
t = T0
while t < T_END:
    web(t, mon_ip, None, "/health", 200, 120, ua="monitor/1.0")
    t += timedelta(minutes=2)
# app server -> database traffic (internal noise)
t = T0
while t < T_END:
    fw(t, SERVERS["web"], SERVERS["db"], 3306, nbytes=rng.randint(2_000, 90_000))
    t += timedelta(minutes=rng.uniform(1, 6))

# ----------------------------------------------------------------------------- attack scenarios
SQLI = ["/products?id=1' OR '1'='1", "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
        "/search?q=%27%3B%20DROP%20TABLE%20orders--", "/api/orders?page=1 AND 1=1",
        "/login?user=admin'--"]
XSS = ["/search?q=<script>alert(1)</script>", "/contact?name=%3Cscript%3Edocument.cookie%3C%2Fscript%3E"]
TRAV = ["/download?file=../../../../etc/passwd", "/static/..%2F..%2F..%2Fetc%2Fshadow",
        "/reports/view?id=../../config.php"]
DIRB = ["/admin", "/admin/login", "/wp-admin", "/.env", "/.git/config", "/backup.zip", "/phpmyadmin",
        "/server-status", "/config.bak", "/old", "/test", "/api/debug", "/shell.php", "/uploads/"]
ATTACK_UA = ["sqlmap/1.8", "Nikto/2.5", "python-requests/2.32", "curl/8.5", "Mozilla/5.0 (compatible)"]

GT = []


def add_gt(iid, scenario, ip, user, start, end, stages):
    GT.append(dict(incident_id=iid, scenario=scenario, attacker_ip=ip, target_user=user or "",
                   start_utc=pd.Timestamp(start).floor("s"), end_utc=pd.Timestamp(end).ceil("s"),
                   stages=stages))


def bruteforce_chain(iid, start, service):
    ip, u = pub_ip(), rng.choice(users)
    dst, dport = (SERVERS["ssh"], 22) if service == "ssh" else (SERVERS["web"], 443)
    t = start
    for p in (22, 443, 3389, 80):                     # quick reconnaissance
        fw(jitter(t, 0, 2), ip, dst, p, "ALLOW" if p in (22, 443, 80) else "DENY")
    for _ in range(rng.randint(45, 140)):            # password guessing
        t = jitter(t, 2, 9)
        fw(t, ip, dst, dport)
        auth(t, rng.choice([u, u, u, "admin", "root"]) if rng.random() < 0.2 else u, ip, service, False,
             geo=GEO[iid])
    t = jitter(t, 3, 10)
    fw(t, ip, dst, dport)
    auth(t, u, ip, service, True, geo=GEO[iid])     # the guess that worked
    t += timedelta(minutes=rng.uniform(3, 15))
    ua = rng.choice(ATTACK_UA)
    for _ in range(rng.randint(18, 40)):             # exploitation of the web app as the victim
        t = jitter(t, 3, 30)
        p = rng.choice(SQLI + TRAV + XSS + ["/admin", "/api/users?all=true", "/upload.php"])
        web(t, ip, u, p, rng.choice([200, 500, 500, 403]), ua=ua,
            method=rng.choice(["GET", "POST"]))
    fw(jitter(t, 10, 60), ip, SERVERS["web"], 443)
    t = jitter(t, 30, 120)
    for _ in range(rng.randint(2, 5)):              # data leaves the network
        t = jitter(t, 20, 90)
        fw(t, SERVERS["web"], ip, 4444, nbytes=rng.randint(8_000_000, 60_000_000))
    add_gt(iid, "A: brute force -> login -> web exploit -> exfil", ip, u, start, t,
           "recon; credential access; initial access; exploitation; exfiltration")


def portscan_webexploit(iid, start):
    ip = pub_ip()
    t = start
    ports = rng.sample(range(1, 10_000), rng.randint(70, 260))
    for p in ports:
        t = jitter(t, 0.3, 1.5)
        fw(t, ip, rng.choice([SERVERS["web"], SERVERS["web"], SERVERS["db"]]), p,
           "ALLOW" if p in (80, 443) else "DENY")
    t += timedelta(minutes=rng.uniform(5, 20))
    ua = rng.choice(ATTACK_UA)
    fw(t, ip, SERVERS["web"], 443)
    for _ in range(rng.randint(60, 140)):            # directory brute force + payloads
        t = jitter(t, 0.5, 4)
        if rng.random() < 0.65:
            web(t, ip, None, rng.choice(DIRB), rng.choice([404, 404, 404, 403, 200]), ua=ua)
        else:
            web(t, ip, None, rng.choice(SQLI + XSS + TRAV), rng.choice([200, 500, 400, 403]), ua=ua)
    add_gt(iid, "B: port scan -> web exploitation", ip, "", start, t,
           "recon; exploitation")


def credential_stuffing(iid, start):
    ip = pub_ip()
    t = start
    victims = rng.sample(users, 2)
    tried = rng.sample(users, rng.randint(25, 40)) + [f"user{rng.randint(100, 999)}" for _ in range(20)] \
        + ["admin", "test", "guest", "support"]
    rng.shuffle(tried)
    for name in tried:
        for _ in range(rng.randint(1, 2)):
            t = jitter(t, 4, 25)
            fw(t, ip, SERVERS["web"], 443)
            auth(t, name, ip, "webportal", name in victims and rng.random() < 0.9, geo=GEO[iid])
    for v in victims:                                  # make sure the victims succeed
        t = jitter(t, 4, 25)
        auth(t, v, ip, "webportal", True, geo=GEO[iid])
    for _ in range(rng.randint(10, 22)):              # use of the stolen account
        t = jitter(t, 10, 60)
        web(t, ip, victims[0], rng.choice(["/account", "/api/profile", "/api/users?page=1",
                                            "/api/users?page=2", "/settings", "/api/orders?page=9"]),
            200, ua="python-requests/2.32")
    add_gt(iid, "C: credential stuffing -> account misuse", ip, victims[0], start, t,
           "credential access; initial access; collection")


def account_takeover(iid, start):
    ip, u = pub_ip(), rng.choice([x for x in users if x not in ADMINS])
    t = start
    fw(t, ip, SERVERS["vpn"], 443)
    auth(t, u, ip, "vpn", True, geo=GEO[iid], method="password")   # no failures: valid stolen password
    t = jitter(t, 20, 90)
    fw(t, ip, SERVERS["web"], 443)
    for i in range(rng.randint(25, 55)):
        t = jitter(t, 8, 45)
        p = rng.choice(["/api/export?table=customers&all=true", f"/reports/download?id={i}",
                        "/api/export?table=payments&all=true", "/reports"])
        web(t, ip, u, p, 200, nbytes=rng.randint(200_000, 5_000_000))
    for _ in range(rng.randint(3, 6)):
        t = jitter(t, 30, 120)
        fw(t, SERVERS["web"], ip, 443, nbytes=rng.randint(20_000_000, 120_000_000))
    add_gt(iid, "D: account takeover (foreign login at night) -> bulk export", ip, u, start, t,
           "initial access; collection; exfiltration")


def low_and_slow(iid, start):
    ip, u = pub_ip(), rng.choice(users)
    t = start
    end = start + timedelta(hours=rng.uniform(5, 7))
    while t < end:
        for _ in range(rng.randint(1, 3)):
            t = jitter(t, 5, 40)
            fw(t, ip, SERVERS["ssh"], 22)
            auth(t, rng.choice([u, "root", "admin"]), ip, "ssh", False, geo=GEO[iid])
        t += timedelta(minutes=rng.uniform(9, 25))
    add_gt(iid, "E: low-and-slow brute force (no success)", ip, u, start, t, "credential access")


GEO = {"INC-01": "RU", "INC-02": "CN", "INC-03": "NL", "INC-04": "BR", "INC-05": "VN", "INC-06": "RU",
       "INC-07": "US", "INC-08": "CN", "INC-09": "NG", "INC-10": "KP", "INC-11": "UA"}


def at(day, hh, mm):
    return T0 + timedelta(days=day, hours=hh, minutes=mm)


bruteforce_chain("INC-01", at(0, 14, 10), "ssh")
portscan_webexploit("INC-02", at(0, 7, 40))
credential_stuffing("INC-03", at(0, 18, 30))
low_and_slow("INC-04", at(0, 21, 0))
bruteforce_chain("INC-05", at(1, 2, 15), "webportal")
account_takeover("INC-06", at(1, 21, 5))
portscan_webexploit("INC-07", at(1, 11, 20))
bruteforce_chain("INC-08", at(2, 6, 45), "webportal")     # inside office hours, harder to spot
credential_stuffing("INC-09", at(2, 16, 0))
account_takeover("INC-10", at(2, 20, 30))
low_and_slow("INC-11", at(2, 3, 0))

# ----------------------------------------------------------------------------- write raw logs with noise
MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def maybe_v6(ip):
    return f"::ffff:{ip}" if ip and rng.random() < 0.01 else ip


def write_firewall(path):
    lines = []
    for e in sorted(FW, key=lambda r: r["ts"]):
        local = e["ts"] + IST                         # firewalls log local time, no zone info
        b = "-" if rng.random() < 0.03 else e["bytes"]
        src, dst = maybe_v6(e["src"]), e["dst"]
        if rng.random() < 0.6:                        # FW-EDGE-01 key=value format
            line = (f"{local:%Y-%m-%d %H:%M:%S} FW-EDGE-01 action={e['action']} proto={e['proto']} "
                    f"src={src} spt={e['spt']} dst={dst} dpt={e['dpt']} bytes={b}")
        else:                                          # FW-EDGE-02 classic syslog, NO YEAR
            line = (f"{MON[local.month - 1]} {local.day:02d} {local:%H:%M:%S} FW-EDGE-02 %FW-6-1001: "
                    f"{e['action'].lower()} {e['proto']} src outside:{src}/{e['spt']} "
                    f"dst inside:{dst}/{e['dpt']} bytes {b}")
        lines.append(line)
        if rng.random() < 0.02:                       # duplicate delivery
            lines.append(line)
        if rng.random() < 0.003:                      # truncated / corrupt line
            lines.append(line[: rng.randint(5, 30)])
    path.write_text("\n".join(lines) + "\n")
    return len(lines)


def write_auth(path):
    ok_words = ["SUCCESS", "Success", "success", "OK"]
    bad_words = ["FAILURE", "Failed", "fail", "DENIED"]
    lines = []
    for e in sorted(AUTH, key=lambda r: r["ts"]):
        r = rng.random()
        if r < 0.4:
            ts = int(pd.Timestamp(e["ts"]).timestamp())                    # epoch seconds (UTC)
        elif r < 0.8:
            ts = f"{e['ts']:%Y-%m-%dT%H:%M:%S}Z"                          # ISO UTC
        else:
            ts = f"{e['ts'] + IST:%Y-%m-%dT%H:%M:%S}+05:30"               # ISO with offset
        u = e["user"]
        r = rng.random()
        if r < 0.15:
            u = u.title()
        elif r < 0.30:
            u = "CORP\\" + u
        elif r < 0.40:
            u = u + "@corp.example"
        ip = None if rng.random() < 0.04 else maybe_v6(e["ip"])
        rec = {"timestamp": ts, "service": e["service"], "method": e["method"],
               "result": rng.choice(ok_words if e["ok"] else bad_words),
               "geo": None if rng.random() < 0.06 else e["geo"]}
        if rng.random() < 0.12:                       # schema drift: older collector uses other keys
            rec.update({"username": u, "ip": ip})
        else:
            rec.update({"user": u, "src_ip": ip})
        line = json.dumps(rec)
        lines.append(line)
        if rng.random() < 0.02:
            lines.append(line)
        if rng.random() < 0.003:
            lines.append(line[: rng.randint(10, 40)])
    path.write_text("\n".join(lines) + "\n")
    return len(lines)


def write_web(path):
    lines = []
    for e in sorted(WEB, key=lambda r: r["ts"]):
        if e["ip"] == mon_ip or rng.random() < 0.5:
            vhost, local, off = "web01", e["ts"], "+0000"
        else:
            vhost, local, off = "web02", e["ts"] + EST + WEB02_SKEW, "-0500"
        ip = "-" if rng.random() < 0.05 else maybe_v6(e["ip"])           # lost behind the load balancer
        b = "-" if rng.random() < 0.03 else e["bytes"]
        line = (f'{vhost} {ip} - {e["user"]} [{local.day:02d}/{MON[local.month - 1]}/{local:%Y:%H:%M:%S} {off}] '
                f'"{e["method"]} {e["path"]} HTTP/1.1" {e["status"]} {b} "-" "{e["ua"]}"')
        lines.append(line)
        if rng.random() < 0.02:
            lines.append(line)
        if rng.random() < 0.003:
            lines.append(line[: rng.randint(10, 50)])
    path.write_text("\n".join(lines) + "\n")
    return len(lines)


if __name__ == "__main__":
    n1 = write_firewall(RAW / "firewall.log")
    n2 = write_auth(RAW / "auth.jsonl")
    n3 = write_web(RAW / "web_access.log")
    gt_dir = ROOT / "data" / "ground_truth"
    gt_dir.mkdir(parents=True, exist_ok=True)
    gt = pd.DataFrame(GT).sort_values("start_utc")
    gt.to_csv(gt_dir / "incidents.csv", index=False)
    print(f"[1] raw lines written: firewall={n1:,} auth={n2:,} web={n3:,}")
    print(f"[1] injected incidents: {len(gt)} (answer key in data/ground_truth/incidents.csv)")
