"""
STEP 2 - Parse and clean the three raw log sources, then normalise them into ONE event table.

What is fixed here (each one is counted in outputs/data_quality_report.csv):
  * three different line formats are parsed with regular expressions / JSON
  * every timestamp is converted to UTC  (firewall = IST without zone, FW-EDGE-02 has no year,
    auth = epoch / ISO-Z / ISO+05:30, web02 = -0500)
  * identifiers are made comparable: usernames lower-cased, "CORP\\" and "@corp.example" removed,
    "::ffff:" removed from IPv4-mapped addresses, result words mapped to success/failure
  * schema drift in auth (user/username, src_ip/ip) is merged
  * URL-encoded paths are decoded so attack patterns can be matched
  * malformed lines are dropped, exact duplicates are removed, missing values are kept as NaN
"""
import json
import re
from urllib.parse import unquote

import numpy as np
import pandas as pd

from config import RAW, PROCESSED, OUT, START_UTC, SERVERS

YEAR = pd.Timestamp(START_UTC).year
IST_OFFSET = pd.Timedelta(hours=5, minutes=30)
SERVER_IPS = set(SERVERS.values())
quality = []


def norm_ip(ip):
    if ip is None or (isinstance(ip, float) and np.isnan(ip)):
        return np.nan
    ip = str(ip).strip()
    if ip in ("", "-", "None", "null"):
        return np.nan
    return ip.replace("::ffff:", "")


def norm_user(u):
    if u is None or (isinstance(u, float) and np.isnan(u)):
        return np.nan
    u = str(u).strip().lower()
    if u in ("", "-"):
        return np.nan
    u = u.split("\\")[-1]            # CORP\jdoe  -> jdoe
    u = u.split("@")[0]              # jdoe@corp  -> jdoe
    return u


def to_num(x):
    return pd.to_numeric(pd.Series(x).replace("-", np.nan), errors="coerce").values


# ----------------------------------------------------------------------------- firewall
FW1 = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<dev>FW-EDGE-01) action=(?P<action>\w+) "
                 r"proto=(?P<proto>\w+) src=(?P<src>\S+) spt=(?P<spt>\d+) dst=(?P<dst>\S+) "
                 r"dpt=(?P<dpt>\d+) bytes=(?P<bytes>\S+)$")
FW2 = re.compile(r"^(?P<ts>\w{3} \d{2} \d{2}:\d{2}:\d{2}) (?P<dev>FW-EDGE-02) %FW-\d-\d+: (?P<action>\w+) "
                 r"(?P<proto>\w+) src outside:(?P<src>[^/\s]+)/(?P<spt>\d+) dst inside:(?P<dst>[^/\s]+)/"
                 r"(?P<dpt>\d+) bytes (?P<bytes>\S+)$")


def clean_firewall():
    lines = (RAW / "firewall.log").read_text().splitlines()
    rows, bad = [], 0
    for ln in lines:
        m = FW1.match(ln) or FW2.match(ln)
        if not m:
            bad += 1
            continue
        rows.append(m.groupdict())
    df = pd.DataFrame(rows)
    # FW-EDGE-02 has no year -> add the collection year (a year boundary would need extra care)
    is2 = df["dev"] == "FW-EDGE-02"
    df.loc[is2, "ts"] = df.loc[is2, "ts"] + f" {YEAR}"
    t1 = pd.to_datetime(df.loc[~is2, "ts"], format="%Y-%m-%d %H:%M:%S")
    t2 = pd.to_datetime(df.loc[is2, "ts"], format="%b %d %H:%M:%S %Y")
    local = pd.concat([t1, t2]).sort_index()
    df["ts"] = (local - IST_OFFSET).dt.tz_localize("UTC")        # IST (no zone) -> UTC
    df["action"] = df["action"].str.upper()
    df["src"] = df["src"].map(norm_ip)
    df["dst"] = df["dst"].map(norm_ip)
    df["dpt"] = df["dpt"].astype(int)
    df["bytes"] = to_num(df["bytes"])
    missing_bytes = int(df["bytes"].isna().sum())
    n_before = len(df)
    df = df.drop_duplicates()
    # the "entity" is the party that is not one of our servers (outbound transfers use dst)
    df["ip"] = np.where(df["src"].isin(SERVER_IPS), df["dst"], df["src"])
    df["direction"] = np.where(df["src"].isin(SERVER_IPS), "outbound", "inbound")
    quality.append(dict(source="firewall", raw_lines=len(lines), malformed=bad,
                        duplicates_removed=n_before - len(df), missing_ip=int(df["ip"].isna().sum()),
                        missing_user=len(df), missing_bytes=missing_bytes, clean_rows=len(df),
                        timestamp_formats="2 (ISO local, syslog without year) - IST, no zone"))
    return df.sort_values("ts").reset_index(drop=True)


# ----------------------------------------------------------------------------- authentication
RESULT_MAP = {"success": "success", "ok": "success", "failure": "failure", "failed": "failure",
              "fail": "failure", "denied": "failure"}


def parse_auth_ts(v):
    if isinstance(v, (int, float)):
        return pd.Timestamp(int(v), unit="s", tz="UTC")
    return pd.Timestamp(v).tz_convert("UTC")


def clean_auth():
    lines = (RAW / "auth.jsonl").read_text().splitlines()
    rows, bad, drift = [], 0, 0
    for ln in lines:
        try:
            r = json.loads(ln)
        except json.JSONDecodeError:
            bad += 1
            continue
        if "username" in r:
            drift += 1
        rows.append(dict(ts=parse_auth_ts(r["timestamp"]),
                         user=r.get("user", r.get("username")),
                         ip=r.get("src_ip", r.get("ip")),
                         service=r.get("service"), method=r.get("method"),
                         result=RESULT_MAP.get(str(r.get("result")).lower(), "unknown"),
                         geo=r.get("geo")))
    df = pd.DataFrame(rows)
    df["user_raw"] = df["user"]
    df["user"] = df["user"].map(norm_user)
    df["ip"] = df["ip"].map(norm_ip)
    missing_geo = int(df["geo"].isna().sum())
    df["geo"] = df["geo"].fillna("UNKNOWN")
    n_before = len(df)
    df = df.drop_duplicates(subset=["ts", "user", "ip", "service", "result", "geo"])
    quality.append(dict(source="auth", raw_lines=len(lines), malformed=bad,
                        duplicates_removed=n_before - len(df), missing_ip=int(df["ip"].isna().sum()),
                        missing_user=int(df["user"].isna().sum()), missing_bytes=np.nan,
                        missing_geo=missing_geo, schema_drift_records=drift,
                        username_variants_fixed=int((df["user_raw"].str.lower() != df["user"]).sum()),
                        clean_rows=len(df),
                        timestamp_formats="3 (epoch, ISO Z, ISO +05:30)"))
    return df.drop(columns="user_raw").sort_values("ts").reset_index(drop=True)


# ----------------------------------------------------------------------------- web access
WEB_RE = re.compile(r'^(?P<vhost>\S+) (?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
                    r'"(?P<method>[A-Z]+) (?P<path>.*?) HTTP/[\d.]+" (?P<status>\d{3}) (?P<bytes>\S+) '
                    r'"[^"]*" "(?P<ua>[^"]*)"$')


def clean_web():
    lines = (RAW / "web_access.log").read_text().splitlines()
    rows, bad = [], 0
    for ln in lines:
        m = WEB_RE.match(ln)
        if not m:
            bad += 1
            continue
        rows.append(m.groupdict())
    df = pd.DataFrame(rows)
    df["ts"] = pd.to_datetime(df["ts"], format="%d/%b/%Y:%H:%M:%S %z", utc=True)  # offset -> UTC
    df["ip"] = df["ip"].map(norm_ip)
    df["user"] = df["user"].map(norm_user)
    df["status"] = df["status"].astype(int)
    df["bytes"] = to_num(df["bytes"])
    missing_bytes = int(df["bytes"].isna().sum())
    df["path"] = df["path"].map(lambda p: unquote(unquote(p)))       # decode %27, %3C ...
    n_before = len(df)
    df = df.drop_duplicates()
    quality.append(dict(source="web", raw_lines=len(lines), malformed=bad,
                        duplicates_removed=n_before - len(df), missing_ip=int(df["ip"].isna().sum()),
                        missing_user=int(df["user"].isna().sum()), missing_bytes=missing_bytes,
                        clean_rows=len(df),
                        timestamp_formats="2 servers (+0000 and -0500); web02 clock skew unknown"))
    return df.sort_values("ts").reset_index(drop=True)


def build_unified(fw, au, wb):
    """One common schema: ts | source | ip | user | event | detail | status | bytes"""
    f = pd.DataFrame(dict(ts=fw["ts"], source="firewall", ip=fw["ip"], user=np.nan,
                          event="conn_" + fw["action"].str.lower(),
                          detail=fw["direction"] + " " + fw["dst"] + ":" + fw["dpt"].astype(str),
                          status=fw["action"], bytes=fw["bytes"]))
    a = pd.DataFrame(dict(ts=au["ts"], source="auth", ip=au["ip"], user=au["user"],
                          event="login_" + au["result"], detail=au["service"] + " geo=" + au["geo"],
                          status=au["result"], bytes=np.nan))
    w = pd.DataFrame(dict(ts=wb["ts"], source="web", ip=wb["ip"], user=wb["user"],
                          event="http_" + wb["method"].str.lower(), detail=wb["path"],
                          status=wb["status"].astype(str), bytes=wb["bytes"]))
    return pd.concat([f, a, w], ignore_index=True).sort_values("ts").reset_index(drop=True)


if __name__ == "__main__":
    fw, au, wb = clean_firewall(), clean_auth(), clean_web()
    fw.to_csv(PROCESSED / "firewall_clean.csv", index=False)
    au.to_csv(PROCESSED / "auth_clean.csv", index=False)
    wb.to_csv(PROCESSED / "web_clean.csv", index=False)
    ev = build_unified(fw, au, wb)
    ev.to_csv(PROCESSED / "events_unified.csv", index=False)
    q = pd.DataFrame(quality)
    q.loc[q.source == "firewall", "missing_user"] = np.nan        # firewall has no user field at all
    q.to_csv(OUT / "data_quality_report.csv", index=False)
    print("[2] data quality report:")
    print(q[["source", "raw_lines", "malformed", "duplicates_removed", "missing_ip", "clean_rows"]]
          .to_string(index=False))
    print(f"[2] unified events: {len(ev):,} rows, {ev.ts.min()} -> {ev.ts.max()}")
