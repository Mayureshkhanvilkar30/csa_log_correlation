"""
STEP 3 - Correlate the three sources and engineer features.

3a. Fill missing identifiers by JOINING sources (every fill gets a confidence label):
      * web request with no IP but a known user  -> IP of that user's most recent successful
        login in the previous 60 min (join by ACCOUNT + TIME WINDOW)          -> "inferred_session"
      * auth event with no IP -> the single firewall connection to the same service within +/-5 s
        (join by TIME WINDOW + SERVICE PORT); several candidates = ambiguous  -> "inferred_firewall"
3b. Aggregate everything per (source IP, 15-minute window) = one row of the feature table.
3c. Label each row with the answer key (used only to evaluate the models).
"""
import re

import numpy as np
import pandas as pd

from config import PROCESSED, ROOT, SERVERS, WINDOW, SESSION_LOOKBACK_MIN, INTERNAL_PREFIX

ATTACK_RE = re.compile(r"(?:'|--|union\s+select|drop\s+table|\sor\s+'|and\s+1=1|<script|\.\./|etc/passwd|"
                       r"etc/shadow|\.php)", re.I)
PROBE_RE = re.compile(r"^/(?:admin|wp-admin|\.env|\.git|backup|phpmyadmin|server-status|config|old|test|"
                      r"api/debug|shell|uploads)", re.I)
EXPORT_RE = re.compile(r"(?:export|download)", re.I)
TOOL_UA_RE = re.compile(r"(?:sqlmap|nikto|python-requests|curl)", re.I)
SERVICE_PORT = {"ssh": (SERVERS["ssh"], 22), "webportal": (SERVERS["web"], 443), "vpn": (SERVERS["vpn"], 443)}


def load():
    fw = pd.read_csv(PROCESSED / "firewall_clean.csv", parse_dates=["ts"])
    au = pd.read_csv(PROCESSED / "auth_clean.csv", parse_dates=["ts"])
    wb = pd.read_csv(PROCESSED / "web_clean.csv", parse_dates=["ts"])
    return fw, au, wb


def fill_web_ip(wb, au):
    """Join web -> auth on user, taking the latest successful login before the request."""
    wb = wb.copy()
    wb["ip_confidence"] = np.where(wb["ip"].notna(), "observed", "missing")
    need = wb[wb["ip"].isna() & wb["user"].notna()].copy()
    logins = au[(au["result"] == "success") & au["ip"].notna()][["ts", "user", "ip"]] \
        .rename(columns={"ts": "login_ts", "ip": "login_ip"}).sort_values("login_ts")
    if len(need):
        m = pd.merge_asof(need.sort_values("ts"), logins, left_on="ts", right_on="login_ts", by="user",
                          direction="backward", tolerance=pd.Timedelta(minutes=SESSION_LOOKBACK_MIN))
        m.index = need.sort_values("ts").index
        ok = m["login_ip"].notna()
        wb.loc[m.index[ok], "ip"] = m.loc[ok, "login_ip"]
        wb.loc[m.index[ok], "ip_confidence"] = "inferred_session"
    return wb


def fill_auth_ip(au, fw):
    """Join auth -> firewall on service port and +/-5 s; accept only a unique candidate."""
    au = au.copy()
    au["ip_confidence"] = np.where(au["ip"].notna(), "observed", "missing")
    for i, r in au[au["ip"].isna()].iterrows():
        dst, dpt = SERVICE_PORT.get(r["service"], (None, None))
        c = fw[(fw["dst"] == dst) & (fw["dpt"] == dpt) & (fw["direction"] == "inbound") &
               ((fw["ts"] - r["ts"]).abs() <= pd.Timedelta(seconds=5))]["src"].unique()
        if len(c) == 1:
            au.loc[i, ["ip", "ip_confidence"]] = [c[0], "inferred_firewall"]
        elif len(c) > 1:
            au.loc[i, "ip_confidence"] = "ambiguous"
    return au


def window_features(fw, au, wb, window=WINDOW):
    W = window
    fw = fw[fw["ip"].notna()].assign(win=lambda d: d["ts"].dt.floor(W))
    au = au[au["ip"].notna()].assign(win=lambda d: d["ts"].dt.floor(W))
    wb = wb[wb["ip"].notna()].assign(win=lambda d: d["ts"].dt.floor(W))

    # ---- firewall
    f = fw.groupby(["ip", "win"]).agg(
        fw_events=("ts", "size"),
        fw_deny=("action", lambda s: (s == "DENY").sum()),
        fw_unique_ports=("dpt", "nunique"),
        fw_bytes_out_mb=("bytes", lambda s: s[fw.loc[s.index, "direction"] == "outbound"].sum() / 1e6),
    )
    f["fw_deny_ratio"] = f["fw_deny"] / f["fw_events"]

    # ---- authentication
    au["fail"] = (au["result"] == "failure").astype(int)
    au["succ"] = (au["result"] == "success").astype(int)
    au["foreign"] = ((au["geo"] != "IN") & (au["geo"] != "UNKNOWN") & (au["succ"] == 1)).astype(int)
    # was this IP ever used by this user for a successful login before?
    au = au.sort_values("ts")
    seen, new_ip = {}, []
    for u, ip, s in zip(au["user"], au["ip"], au["succ"]):
        prev = seen.setdefault(u, set())
        new_ip.append(int(s == 1 and len(prev) > 0 and ip not in prev))
        if s == 1:
            prev.add(ip)
    au["new_ip"] = new_ip
    a = au.groupby(["ip", "win"]).agg(
        auth_fail=("fail", "sum"), auth_success=("succ", "sum"),
        auth_unique_users=("user", "nunique"), auth_foreign_success=("foreign", "sum"),
        auth_new_ip_success=("new_ip", "sum"))

    # ---- web
    wb["attack"] = wb["path"].str.contains(ATTACK_RE).astype(int)
    wb["probe"] = wb["path"].str.contains(PROBE_RE).astype(int)
    wb["export"] = wb["path"].str.contains(EXPORT_RE).astype(int)
    wb["tool_ua"] = wb["ua"].str.contains(TOOL_UA_RE).astype(int)
    wb["s4"] = wb["status"].between(400, 499).astype(int)
    wb["s5"] = (wb["status"] >= 500).astype(int)
    w = wb.groupby(["ip", "win"]).agg(
        web_requests=("ts", "size"), web_4xx=("s4", "sum"), web_5xx=("s5", "sum"),
        web_attack_payloads=("attack", "sum"), web_admin_probes=("probe", "sum"),
        web_export_requests=("export", "sum"), web_tool_useragent=("tool_ua", "sum"),
        web_unique_paths=("path", "nunique"), web_bytes_mb=("bytes", lambda s: s.sum() / 1e6),
        web_inferred_ip=("ip_confidence", lambda s: (s == "inferred_session").sum()))
    w["web_error_ratio"] = (w["web_4xx"] + w["web_5xx"]) / w["web_requests"]

    X = f.join(a, how="outer").join(w, how="outer").fillna(0).reset_index()

    # ---- cross-source / behavioural features
    X["n_sources"] = ((X["fw_events"] > 0).astype(int) + ((X["auth_fail"] + X["auth_success"]) > 0)
                      + (X["web_requests"] > 0))
    X["is_internal"] = X["ip"].str.startswith(INTERNAL_PREFIX).astype(int)
    ist_hour = (X["win"] + pd.Timedelta(hours=5, minutes=30)).dt.hour
    X["off_hours"] = ((ist_hour < 6) | (ist_hour >= 23)).astype(int)
    # history per IP: failures in the last 1 h and 6 h (catches "fail then succeed" and low-and-slow)
    X = X.sort_values(["ip", "win"])
    per_ip = X.set_index("win").groupby("ip")["auth_fail"]
    X["auth_fail_1h"] = per_ip.rolling("60min").sum().values
    X["auth_fail_6h"] = per_ip.rolling("360min").sum().values
    X["fail_then_success"] = ((X["auth_fail_1h"] >= 5) & (X["auth_success"] > 0)).astype(int)
    return X.reset_index(drop=True)


def add_labels(X, window=WINDOW):
    gt = pd.read_csv(ROOT / "data" / "ground_truth" / "incidents.csv", parse_dates=["start_utc", "end_utc"])
    gt["start_utc"] = gt["start_utc"].dt.tz_localize("UTC")
    gt["end_utc"] = gt["end_utc"].dt.tz_localize("UTC")
    X["label"], X["incident_id"] = 0, ""
    wlen = pd.Timedelta(window)
    for _, g in gt.iterrows():
        hit = (X["ip"] == g["attacker_ip"]) & (X["win"] + wlen > g["start_utc"]) & (X["win"] <= g["end_utc"])
        X.loc[hit, "label"] = 1
        X.loc[hit, "incident_id"] = g["incident_id"]
    return X


FEATURES = ["fw_events", "fw_deny", "fw_deny_ratio", "fw_unique_ports", "fw_bytes_out_mb",
            "auth_fail", "auth_success", "auth_unique_users", "auth_foreign_success", "auth_new_ip_success",
            "auth_fail_1h", "auth_fail_6h", "fail_then_success",
            "web_requests", "web_4xx", "web_5xx", "web_error_ratio", "web_attack_payloads",
            "web_admin_probes", "web_export_requests", "web_tool_useragent", "web_unique_paths", "web_bytes_mb",
            "n_sources", "is_internal", "off_hours"]

if __name__ == "__main__":
    fw, au, wb = load()
    wb = fill_web_ip(wb, au)
    au = fill_auth_ip(au, fw)
    wb.to_csv(PROCESSED / "web_enriched.csv", index=False)
    au.to_csv(PROCESSED / "auth_enriched.csv", index=False)
    link = pd.concat([au["ip_confidence"].value_counts().rename("auth"),
                      wb["ip_confidence"].value_counts().rename("web")], axis=1).fillna(0).astype(int)
    link.to_csv(ROOT / "outputs" / "identifier_linking.csv")
    print("[3] identifier recovery (IP confidence):\n" + link.to_string())
    X = add_labels(window_features(fw, au, wb))
    X.to_csv(PROCESSED / "features.csv", index=False)
    print(f"[3] feature table: {len(X):,} (IP, {WINDOW}) windows x {len(FEATURES)} features; "
          f"malicious windows = {X.label.sum()} ({X.label.mean():.2%})")
