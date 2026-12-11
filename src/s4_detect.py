"""
STEP 4 - Detection: correlation rules + machine learning, evaluation, and incident timelines.

Models compared on the same (IP, 15-min) windows:
    1. Correlation rules (hand-written, explainable)
    2. Isolation Forest (unsupervised anomaly detection, no labels needed)
    3. Random Forest using ONE source only (firewall / auth / web)  -> what a siloed analyst sees
    4. Random Forest using ALL correlated features
    5. Hybrid = rules OR Random Forest
Random Forest scores come from 5-fold StratifiedGroupKFold cross-validation grouped by IP, so the same
attacker IP is never in both the training and the test fold (no leakage).

Then alerted windows are grouped into incidents and every related event from the three sources is
pulled into one timeline, tagged with a kill-chain stage and a correlation confidence.
"""
import json

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (precision_score, recall_score, f1_score, roc_auc_score,
                             average_precision_score, confusion_matrix)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

from config import PROCESSED, OUT, ROOT, SEED, WINDOW
from s3_features import FEATURES, ATTACK_RE, PROBE_RE, EXPORT_RE

FW_F = [f for f in FEATURES if f.startswith("fw_")]
AUTH_F = [f for f in FEATURES if f.startswith("auth_")] + ["fail_then_success"]
WEB_F = [f for f in FEATURES if f.startswith("web_")]

# ----------------------------------------------------------------------------- 1. rules
RULES = {  # name: (condition, weight, source, explanation)
    "R1_brute_force":       (lambda X: X.auth_fail >= 10, 3, "auth", ">=10 failed logins from one IP in 15 min"),
    "R2_fail_then_success": (lambda X: (X.fail_then_success == 1) & (X.is_internal == 0), 5, "auth",
                             ">=5 failures in 1 h then a success, from outside the office network"),
    "R3_cred_stuffing":     (lambda X: X.auth_unique_users >= 5, 4, "auth", ">=5 different accounts tried by one IP"),
    "R4_slow_brute_force":  (lambda X: X.auth_fail_6h >= 15, 3, "auth", ">=15 failures in 6 h (low and slow)"),
    "R5_suspicious_login":  (lambda X: (X.auth_foreign_success > 0) & ((X.off_hours == 1) | (X.auth_new_ip_success > 0)),
                             4, "auth", "success from foreign country at night or from a new IP"),
    "R6_port_scan":         (lambda X: (X.fw_unique_ports >= 20) & (X.fw_deny_ratio >= 0.5), 3, "firewall",
                             ">=20 ports, mostly denied"),
    "R7_exfiltration":      (lambda X: (X.fw_bytes_out_mb >= 5) | (X.web_bytes_mb >= 20), 4, "firewall/web",
                             ">=5 MB outbound or >=20 MB downloaded"),
    "R8_web_attack":        (lambda X: X.web_attack_payloads >= 2, 4, "web", ">=2 SQLi/XSS/traversal payloads"),
    "R9_dir_bruteforce":    (lambda X: (X.web_admin_probes >= 5) | ((X.web_4xx >= 20) & (X.web_tool_useragent > 0)),
                             3, "web", "admin-path probing or many 404s with an attack tool"),
}
ALERT_THRESHOLD = 3


def apply_rules(X):
    R = pd.DataFrame({n: c(X).astype(int) for n, (c, *_rest) in RULES.items()}, index=X.index)
    score = sum(R[n] * w for n, (_, w, *_r) in RULES.items())
    # correlation bonus: evidence from two or more log sources in the same window
    srcs = pd.DataFrame({s: R[[n for n, v in RULES.items() if s in v[2]]].max(axis=1)
                         for s in ("firewall", "auth", "web")})
    score = score + 2 * (srcs.sum(axis=1) >= 2)
    return R, score


def metrics(name, y, pred, score=None):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    d = dict(model=name, precision=precision_score(y, pred, zero_division=0),
             recall=recall_score(y, pred, zero_division=0), f1=f1_score(y, pred, zero_division=0),
             roc_auc=np.nan, pr_auc=np.nan, tp=tp, fp=fp, fn=fn, tn=tn)
    if score is not None:
        d["roc_auc"] = roc_auc_score(y, score)
        d["pr_auc"] = average_precision_score(y, score)
    return d


def cv_rf(X, y, groups, cols):
    """Out-of-fold probabilities from a class-balanced Random Forest."""
    proba = np.zeros(len(X))
    imp = np.zeros(len(cols))
    for tr, te in StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(X, y, groups):
        rf = RandomForestClassifier(n_estimators=300, max_depth=8, min_samples_leaf=2,
                                    class_weight="balanced", random_state=SEED, n_jobs=-1)
        rf.fit(X.iloc[tr][cols], y.iloc[tr])
        proba[te] = rf.predict_proba(X.iloc[te][cols])[:, 1]
        imp += rf.feature_importances_ / 5
    return proba, pd.Series(imp, index=cols).sort_values(ascending=False)


# ----------------------------------------------------------------------------- incidents + timeline
def stage_of(row):
    s, ev, d = row["source"], row["event"], str(row["detail"])
    if s == "firewall":
        if row["status"] == "DENY":
            return "1 Reconnaissance"
        if d.startswith("outbound") and (row["bytes"] or 0) >= 5e6:
            return "5 Exfiltration"
        return "0 Network activity"
    if s == "auth":
        return "2 Credential access" if ev == "login_failure" else "3 Initial access"
    if ATTACK_RE.search(d) or PROBE_RE.search(d):
        return "4 Exploitation"
    if EXPORT_RE.search(d):
        return "5 Exfiltration"
    return "0 Web activity"


def build_incidents(X, alert_col):
    al = X[X[alert_col] == 1].sort_values(["ip", "win"])
    incs = []
    for ip, g in al.groupby("ip"):
        start = g["win"].iloc[0]
        prev = start
        rows = [g.iloc[0]]
        for _, r in list(g.iterrows())[1:]:
            if r["win"] - prev > pd.Timedelta(hours=2):         # gap > 2 h -> new incident
                incs.append((ip, rows))
                rows = []
            rows.append(r)
            prev = r["win"]
        incs.append((ip, rows))
    au = pd.read_csv(PROCESSED / "auth_enriched.csv", parse_dates=["ts"])
    wb = pd.read_csv(PROCESSED / "web_enriched.csv", parse_dates=["ts"])
    fw = pd.read_csv(PROCESSED / "firewall_clean.csv", parse_dates=["ts"])
    out, timeline = [], []
    for k, (ip, rows) in enumerate(incs, 1):
        g = pd.DataFrame(rows)
        t1, t2 = g["win"].min() - pd.Timedelta(WINDOW), g["win"].max() + 2 * pd.Timedelta(WINDOW)
        a = au[(au.ip == ip) & au.ts.between(t1, t2)]
        users = sorted(a.loc[a.result == "success", "user"].dropna().unique())
        # pull events: same IP (direct) + same compromised account from another/unknown IP (account link)
        ev = []
        f = fw[(fw.ip == ip) & fw.ts.between(t1, t2)]
        ev.append(pd.DataFrame(dict(ts=f.ts, source="firewall", ip=f.ip, user=np.nan,
                                    event="conn_" + f.action.str.lower(),
                                    detail=f.direction + " " + f.dst + ":" + f.dpt.astype(str),
                                    status=f.action, bytes=f.bytes, link="direct IP")))
        a2 = au[au.ts.between(t1, t2) & ((au.ip == ip) | (au.user.isin(users) & au.ip.isna()))]
        ev.append(pd.DataFrame(dict(ts=a2.ts, source="auth", ip=a2.ip, user=a2.user,
                                    event="login_" + a2.result, detail=a2.service + " geo=" + a2.geo,
                                    status=a2.result, bytes=np.nan,
                                    link=np.where(a2.ip_confidence == "observed", "direct IP",
                                                  "inferred IP (firewall join)"))))
        w = wb[wb.ts.between(t1, t2) & ((wb.ip == ip) | (wb.user.isin(users) & (wb.ip_confidence == "missing")))]
        ev.append(pd.DataFrame(dict(ts=w.ts, source="web", ip=w.ip, user=w.user,
                                    event="http_" + w.method.str.lower(), detail=w.path,
                                    status=w.status.astype(str), bytes=w.bytes,
                                    link=np.select([w.ip_confidence == "observed",
                                                    w.ip_confidence == "inferred_session"],
                                                   ["direct IP", "inferred IP (session join)"],
                                                   "account only (no IP)"))))
        tl = pd.concat(ev, ignore_index=True).sort_values("ts")
        tl["stage"] = tl.apply(stage_of, axis=1)
        tl.insert(0, "det_incident", f"DET-{k:02d}")
        timeline.append(tl)
        stages = sorted({s for s in tl["stage"] if not s.startswith("0")})
        conf = (tl["link"] == "direct IP").mean()
        out.append(dict(det_incident=f"DET-{k:02d}", ip=ip, users=";".join(users),
                        first_alert=g["win"].min(), last_alert=g["win"].max() + pd.Timedelta(WINDOW),
                        alert_windows=len(g), max_rule_score=g["rule_score"].max(),
                        max_rf_proba=round(g["rf_all_proba"].max(), 3), sources=int(g["n_sources"].max()),
                        stages="; ".join(s[2:] for s in stages), n_events=len(tl),
                        pct_direct_ip_links=round(100 * conf, 1),
                        rules_fired="; ".join(sorted({n for _, r in g.iterrows() for n in RULES if r[n] == 1})),
                        true_incident=g["incident_id"].replace("", np.nan).dropna().mode().iloc[0]
                        if (g["incident_id"] != "").any() else "FALSE POSITIVE"))
    inc = pd.DataFrame(out)
    # priority = severity of evidence + breadth across sources + kill-chain depth
    inc["priority_score"] = (inc["max_rule_score"] + 3 * inc["sources"] +
                             2 * inc["stages"].str.count(";").add(1).where(inc["stages"] != "", 0)
                             + 5 * inc["max_rf_proba"]).round(1)
    inc["priority"] = pd.cut(inc["priority_score"], [-1, 12, 22, 999], labels=["Low", "Medium", "High"])
    inc = inc.sort_values("priority_score", ascending=False)
    return inc, pd.concat(timeline, ignore_index=True) if timeline else pd.DataFrame()


if __name__ == "__main__":
    X = pd.read_csv(PROCESSED / "features.csv", parse_dates=["win"])
    X["incident_id"] = X["incident_id"].fillna("")
    y, groups = X["label"], X["ip"]

    R, X["rule_score"] = apply_rules(X)
    X = pd.concat([X, R], axis=1)
    X["rule_alert"] = (X["rule_score"] >= ALERT_THRESHOLD).astype(int)

    iso = IsolationForest(n_estimators=300, contamination=0.03, random_state=SEED)
    Z = StandardScaler().fit_transform(X[FEATURES])
    iso.fit(Z)
    X["iso_score"] = -iso.score_samples(Z)                 # higher = more anomalous
    X["iso_alert"] = (iso.predict(Z) == -1).astype(int)

    results, importances = [], {}
    results.append(metrics("Correlation rules", y, X["rule_alert"], X["rule_score"]))
    results.append(metrics("Isolation Forest (unsupervised)", y, X["iso_alert"], X["iso_score"]))
    for name, cols in [("RF - firewall only", FW_F), ("RF - auth only", AUTH_F), ("RF - web only", WEB_F),
                       ("RF - all 3 sources (correlated)", FEATURES)]:
        p, imp = cv_rf(X, y, groups, cols)
        key = "rf_all" if "all 3" in name else "rf_" + name.split(" - ")[1].split()[0]
        X[key + "_proba"] = p
        importances[name] = imp
        results.append(metrics(name, y, (p >= 0.5).astype(int), p))
    X["rf_alert"] = (X["rf_all_proba"] >= 0.5).astype(int)
    X["hybrid_alert"] = ((X["rule_alert"] == 1) | (X["rf_alert"] == 1)).astype(int)
    results.append(metrics("Hybrid (rules OR RF)", y, X["hybrid_alert"],
                           np.maximum(X["rule_score"] / X["rule_score"].max(), X["rf_all_proba"])))
    res = pd.DataFrame(results)
    res.to_csv(OUT / "model_metrics.csv", index=False)
    importances["RF - all 3 sources (correlated)"].rename("importance").to_csv(OUT / "feature_importance.csv")

    # per-rule hit table
    rule_tab = pd.DataFrame([dict(rule=n, source=v[2], weight=v[1], meaning=v[3], fired=int(X[n].sum()),
                                  on_malicious=int(X.loc[y == 1, n].sum()),
                                  on_benign=int(X.loc[y == 0, n].sum())) for n, v in RULES.items()])
    rule_tab.to_csv(OUT / "rule_hits.csv", index=False)

    X.to_csv(OUT / "scored_windows.csv", index=False)
    inc, tl = build_incidents(X, "hybrid_alert")
    inc.to_csv(OUT / "incidents_detected.csv", index=False)
    tl.to_csv(OUT / "incident_timeline.csv", index=False)

    # incident-level evaluation against the answer key
    gt = pd.read_csv(ROOT / "data" / "ground_truth" / "incidents.csv", parse_dates=["start_utc", "end_utc"])
    det = X[X["hybrid_alert"] == 1]
    rows = []
    for _, g in gt.iterrows():
        d = det[det["incident_id"] == g["incident_id"]]
        first = d["win"].min() + pd.Timedelta(WINDOW) if len(d) else pd.NaT  # alert available at window end
        ttd = (first.tz_localize(None) - g["start_utc"]).total_seconds() / 60 if len(d) else np.nan
        rows.append(dict(incident_id=g["incident_id"], scenario=g["scenario"], detected=bool(len(d)),
                         windows_alerted=len(d), windows_total=int((X["incident_id"] == g["incident_id"]).sum()),
                         minutes_to_detect=round(ttd, 1) if len(d) else np.nan,
                         rules_fired="; ".join(sorted({n for _, r in d.iterrows() for n in RULES if r[n] == 1}))))
    ie = pd.DataFrame(rows)
    ie.to_csv(OUT / "incident_evaluation.csv", index=False)

    summary = dict(windows=len(X), malicious_windows=int(y.sum()), incidents_injected=len(gt),
                   incidents_detected=int(ie["detected"].sum()),
                   detected_incident_groups=len(inc),
                   false_positive_groups=int((inc["true_incident"] == "FALSE POSITIVE").sum()),
                   median_minutes_to_detect=float(ie["minutes_to_detect"].median()))
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2))
    # sensitivity of the correlation window size (how much does the join window matter?)
    from s3_features import load, fill_web_ip, fill_auth_ip, window_features, add_labels
    fw0, au0, wb0 = load()
    wb0, au0 = fill_web_ip(wb0, au0), fill_auth_ip(au0, fw0)
    sens = []
    for wsize in ["5min", "15min", "30min", "60min"]:
        Xs = add_labels(window_features(fw0, au0, wb0, wsize), wsize)
        Rs, sc = apply_rules(Xs)
        p, _ = cv_rf(Xs, Xs["label"], Xs["ip"], FEATURES)
        m1 = metrics("rules", Xs["label"], (sc >= ALERT_THRESHOLD).astype(int))
        m2 = metrics("rf", Xs["label"], (p >= 0.5).astype(int), p)
        sens.append(dict(window=wsize, windows=len(Xs), malicious=int(Xs["label"].sum()),
                         rules_precision=m1["precision"], rules_recall=m1["recall"], rules_f1=m1["f1"],
                         rf_precision=m2["precision"], rf_recall=m2["recall"], rf_f1=m2["f1"],
                         rf_pr_auc=m2["pr_auc"]))
    sens = pd.DataFrame(sens).round(3)
    sens.to_csv(OUT / "window_sensitivity.csv", index=False)
    print("[4] window-size sensitivity:\n" + sens.to_string(index=False))
    pd.set_option("display.width", 200)
    print("[4] window-level metrics:\n" + res.round(3).to_string(index=False))
    print("[4] incident-level:\n" + ie[["incident_id", "detected", "windows_alerted", "windows_total",
                                         "minutes_to_detect"]].to_string(index=False))
    print("[4] summary:", summary)
