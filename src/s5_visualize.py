"""
STEP 5 - Visualisation.
  * static PNG figures for the report and slides   -> outputs/figures/*.png
  * one self-contained interactive dashboard       -> outputs/dashboard.html  (open in any browser)
(An optional live version is in dashboard_app.py:  streamlit run dashboard_app.py)
"""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from sklearn.metrics import precision_recall_curve

from config import OUT, FIG, PROCESSED, ROOT, SOURCE_COLORS, C_ATTACK, C_BENIGN, C_GREY, C_FW, C_AUTH, C_WEB
from s3_features import FEATURES

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.edgecolor": "#bbbbbb", "axes.grid": True,
                     "grid.color": "#eeeeee", "axes.titleweight": "bold", "axes.titlesize": 12,
                     "figure.dpi": 100, "savefig.dpi": 200, "savefig.bbox": "tight"})
STAGE_ORDER = ["0 Network activity", "0 Web activity", "1 Reconnaissance", "2 Credential access",
               "3 Initial access", "4 Exploitation", "5 Exfiltration"]

ev = pd.read_csv(PROCESSED / "events_unified.csv", parse_dates=["ts"])
X = pd.read_csv(OUT / "scored_windows.csv", parse_dates=["win"])
res = pd.read_csv(OUT / "model_metrics.csv")
imp = pd.read_csv(OUT / "feature_importance.csv", index_col=0)["importance"]
q = pd.read_csv(OUT / "data_quality_report.csv")
link = pd.read_csv(OUT / "identifier_linking.csv", index_col=0)
inc = pd.read_csv(OUT / "incidents_detected.csv", parse_dates=["first_alert", "last_alert"])
tl = pd.read_csv(OUT / "incident_timeline.csv", parse_dates=["ts"])
ie = pd.read_csv(OUT / "incident_evaluation.csv")
sens = pd.read_csv(OUT / "window_sensitivity.csv")
rules = pd.read_csv(OUT / "rule_hits.csv")
gt = pd.read_csv(ROOT / "data" / "ground_truth" / "incidents.csv", parse_dates=["start_utc", "end_utc"])
summary = json.loads((OUT / "summary.json").read_text())


def save(fig, name):
    fig.savefig(FIG / name)
    plt.close(fig)


# 1 ---------------------------------------------------------------- data quality
fig, axes = plt.subplots(1, 4, figsize=(12, 2.8), sharey=True)
for ax, col, title in zip(axes, ["malformed", "duplicates_removed", "missing_ip", "missing_bytes"],
                          ["Malformed lines", "Duplicates removed", "Missing IP", "Missing bytes"]):
    vals = q.set_index("source")[col].reindex(["firewall", "auth", "web"]).fillna(0)
    ax.barh(vals.index, vals.values, color=[SOURCE_COLORS[s] for s in vals.index], height=0.6)
    for i, v in enumerate(vals.values):
        ax.text(v, i, f" {int(v)}", va="center", fontsize=9)
    ax.set_title(title, fontsize=10)
    ax.grid(axis="y", visible=False)
    ax.set_xlim(0, max(vals.max() * 1.3, 1))
fig.suptitle("Data quality problems found during cleaning", fontweight="bold", x=0.08, ha="left")
fig.tight_layout()
save(fig, "fig1_data_quality.png")

# 2 ---------------------------------------------------------------- event volume over time
hourly = ev.set_index("ts").groupby("source").resample("1h").size().unstack(0).fillna(0)
fig, axes = plt.subplots(3, 1, figsize=(12, 6), sharex=True)
for ax, s in zip(axes, ["firewall", "auth", "web"]):
    ax.plot(hourly.index, hourly[s], color=SOURCE_COLORS[s], lw=1.6)
    ax.fill_between(hourly.index, hourly[s], color=SOURCE_COLORS[s], alpha=0.12)
    for _, g in gt.iterrows():
        ax.axvspan(g.start_utc.tz_localize("UTC"), g.end_utc.tz_localize("UTC"), color=C_ATTACK, alpha=0.15, lw=0)
    ax.set_ylabel(f"{s}\nevents/h")
for _, g in gt.iterrows():
    axes[0].text(g.start_utc.tz_localize("UTC"), axes[0].get_ylim()[1], g.incident_id, fontsize=7,
                 color=C_ATTACK, rotation=90, va="top", ha="right")
axes[-1].xaxis.set_major_formatter(mdates.DateFormatter("%d %b\n%H:%M"))
axes[0].set_title("Events per hour by log source (UTC); red bands = injected attack incidents", loc="left")
fig.tight_layout()
save(fig, "fig2_event_volume.png")

# 3 ---------------------------------------------------------------- incident timelines (swimlanes)
def swimlane(det_ip, title, fname):
    d = inc[inc.ip == det_ip].iloc[0]
    t = tl[tl.det_incident == d.det_incident].copy()
    t["y"] = t["stage"].map({s: i for i, s in enumerate(STAGE_ORDER)})
    fig, ax = plt.subplots(figsize=(12, 3.8))
    for s, g in t.groupby("source"):
        ax.scatter(g.ts, g.y + {"firewall": -0.18, "auth": 0, "web": 0.18}[s], s=16, color=SOURCE_COLORS[s],
                   label=s, alpha=0.8, edgecolor="white", linewidth=0.4)
    ax.set_yticks(range(len(STAGE_ORDER)))
    ax.set_yticklabels([s[2:] for s in STAGE_ORDER])
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.set_xlabel("time (UTC)")
    ax.legend(loc="center left", bbox_to_anchor=(1.0, 0.5), frameon=False, title="source")
    ax.set_title(title, loc="left")
    fig.tight_layout()
    save(fig, fname)


tp = inc[inc.true_incident != "FALSE POSITIVE"].set_index("true_incident")
swimlane(tp.loc["INC-01", "ip"], "Incident INC-01: brute force -> login -> web exploitation -> exfiltration "
         "(3 sources joined on IP + account)", "fig3_timeline_inc01.png")
swimlane(tp.loc["INC-06", "ip"], "Incident INC-06: account takeover - a clean foreign login at night, "
         "then bulk export", "fig4_timeline_inc06.png")

# 5 ---------------------------------------------------------------- model comparison (F1 bars + P/R)
r = res.set_index("model").iloc[::-1]
fig, ax = plt.subplots(figsize=(9, 4))
y = np.arange(len(r))
ax.barh(y, r["f1"], color=[C_ATTACK if "all 3" in m or "Hybrid" in m else C_FW for m in r.index], height=0.55)
for i, (m, row) in enumerate(r.iterrows()):
    ax.text(row.f1 + 0.01, i, f"F1 {row.f1:.2f}  (P {row.precision:.2f}, R {row.recall:.2f})", va="center", fontsize=9)
ax.set_yticks(y)
ax.set_yticklabels(r.index)
ax.set_xlim(0, 1.35)
ax.set_xlabel("F1 score on (IP, 15-min) windows - cross-validated")
ax.grid(axis="y", visible=False)
ax.set_title("Correlating all three sources beats any single source", loc="left")
save(fig, "fig5_model_comparison.png")

# 6 ---------------------------------------------------------------- confusion matrices
fig, axes = plt.subplots(1, 4, figsize=(13, 3.2))
for ax, m in zip(axes, ["Correlation rules", "Isolation Forest (unsupervised)",
                        "RF - all 3 sources (correlated)", "Hybrid (rules OR RF)"]):
    row = res.set_index("model").loc[m]
    cm = np.array([[row.tn, row.fp], [row.fn, row.tp]])
    ax.imshow(np.log1p(cm), cmap="Blues")
    for (i, j), v in np.ndenumerate(cm):
        ax.text(j, i, int(v), ha="center", va="center", fontsize=12,
                color="white" if np.log1p(v) > np.log1p(cm).max() * 0.6 else "#191919")
    ax.set_xticks([0, 1], ["benign", "attack"])
    ax.set_yticks([0, 1], ["benign", "attack"])
    ax.set_xlabel("predicted")
    ax.set_ylabel("actual")
    ax.grid(False)
    ax.set_title(m.replace(" (unsupervised)", "").replace(" (correlated)", ""), fontsize=10)
fig.tight_layout()
save(fig, "fig6_confusion_matrices.png")

# 7 ---------------------------------------------------------------- feature importance
top = imp.head(12).iloc[::-1]
src_col = lambda f: C_FW if f.startswith("fw_") else C_AUTH if f.startswith("auth_") or f == "fail_then_success" \
    else C_WEB if f.startswith("web_") else C_GREY
fig, ax = plt.subplots(figsize=(8, 4.2))
ax.barh(top.index, top.values, color=[src_col(f) for f in top.index], height=0.6)
ax.grid(axis="y", visible=False)
ax.set_xlabel("Random Forest importance")
from matplotlib.patches import Patch
ax.legend(handles=[Patch(color=C_FW, label="firewall"), Patch(color=C_AUTH, label="auth"),
                   Patch(color=C_WEB, label="web"), Patch(color=C_GREY, label="cross-source")],
          frameon=False, loc="lower right")
ax.set_title("Top 12 features (Random Forest, all sources)", loc="left")
save(fig, "fig7_feature_importance.png")

# 8 ---------------------------------------------------------------- precision-recall curves
fig, ax = plt.subplots(figsize=(7, 4.6))
curves = [("rf_all_proba", "RF all 3 sources", C_ATTACK), ("rf_auth_proba", "RF auth only", C_AUTH),
          ("rf_web_proba", "RF web only", C_WEB), ("rf_firewall_proba", "RF firewall only", C_FW),
          ("iso_score", "Isolation Forest", "#6a4ce2")]
for col, name, c in curves:
    p, rc, _ = precision_recall_curve(X["label"], X[col])
    ap = res.set_index("model")["pr_auc"]
    ax.plot(rc, p, color=c, lw=2, label=name)
ax.set_xlabel("recall")
ax.set_ylabel("precision")
ax.set_ylim(0, 1.03)
ax.legend(frameon=False, loc="lower left")
ax.set_title("Precision-recall curves", loc="left")
save(fig, "fig8_pr_curves.png")

# 9 ---------------------------------------------------------------- identifier linking / uncertainty
fig, ax = plt.subplots(figsize=(8, 2.8))
cats = ["observed", "inferred_firewall", "inferred_session", "ambiguous", "missing"]
cols = ["#257de0", "#00b894", "#f2a600", "#ee7fac", "#9aa5b1"]
for i, s in enumerate(["auth", "web"]):
    left = 0
    tot = link[s].sum()
    for c, col in zip(cats, cols):
        v = link[s].get(c, 0)
        if v:
            ax.barh(i, v / tot * 100, left=left, color=col, height=0.55, edgecolor="white", linewidth=2,
                    label=c if i == 1 or s == "auth" and c in ("inferred_firewall", "ambiguous") else None)
            if v / tot > 0.02:
                ax.text(left + v / tot * 50, i, f"{v}", ha="center", va="center", fontsize=8,
                        color="white" if c == "observed" else "#191919")
            left += v / tot * 100
ax.set_yticks([0, 1], ["auth events", "web events"])
ax.set_xlabel("% of events by source-IP confidence")
handles, labels = ax.get_legend_handles_labels()
uniq = dict(zip(labels, handles))
ax.legend(uniq.values(), uniq.keys(), frameon=False, ncol=5, loc="upper center", bbox_to_anchor=(0.5, -0.35),
          fontsize=8)
ax.grid(axis="y", visible=False)
ax.set_title("How each event got its IP address (correlation confidence)", loc="left")
save(fig, "fig9_link_confidence.png")

# 10 --------------------------------------------------------------- feature correlation heatmap
corr = X[FEATURES + ["label"]].corr()
fig, ax = plt.subplots(figsize=(10, 8.5))
im = ax.imshow(corr, cmap="RdBu_r", vmin=-1, vmax=1)
ax.set_xticks(range(len(corr)), corr.columns, rotation=90, fontsize=8)
ax.set_yticks(range(len(corr)), corr.columns, fontsize=8)
ax.grid(False)
fig.colorbar(im, ax=ax, shrink=0.7, label="Pearson correlation")
ax.set_title("Correlation between engineered features (and the label)", loc="left")
save(fig, "fig10_feature_correlation.png")

# 11 --------------------------------------------------------------- window sensitivity
fig, ax = plt.subplots(figsize=(7, 3.6))
xs = sens["window"]
ax.plot(xs, sens["rules_f1"], marker="o", ms=8, lw=2, color=C_FW, label="Correlation rules")
ax.plot(xs, sens["rf_f1"], marker="o", ms=8, lw=2, color=C_ATTACK, label="Random Forest (all sources)")
for i, rr in sens.iterrows():
    ax.text(i, rr.rules_f1 - 0.035, f"{rr.rules_f1:.2f}", ha="center", fontsize=8, color=C_GREY)
    ax.text(i, rr.rf_f1 + 0.015, f"{rr.rf_f1:.2f}", ha="center", fontsize=8, color=C_GREY)
ax.set_ylim(0.6, 1.02)
ax.set_xlabel("correlation window size")
ax.set_ylabel("F1")
ax.legend(frameon=False, loc="lower left")
ax.set_title("Sensitivity to the time-window size", loc="left")
save(fig, "fig11_window_sensitivity.png")

# --------------------------------------------------------------- interactive dashboard (Plotly)
LAYOUT = dict(template="plotly_white", font=dict(family="Segoe UI, Arial", size=12),
              margin=dict(l=60, r=20, t=50, b=40), hoverlabel=dict(bgcolor="white"))

# a) stacked volume
f1 = go.Figure()
ev15 = ev.set_index("ts").groupby("source").resample("15min").size().unstack(0).fillna(0)
for s in ["firewall", "auth", "web"]:
    f1.add_trace(go.Scatter(x=ev15.index, y=ev15[s], name=s, mode="lines", line=dict(width=1.5, color=SOURCE_COLORS[s]),
                            hovertemplate="%{x}<br>" + s + ": %{y} events<extra></extra>"))
for _, g in gt.iterrows():
    f1.add_vrect(x0=g.start_utc, x1=g.end_utc, fillcolor=C_ATTACK, opacity=0.15, line_width=0,
                 annotation_text=g.incident_id, annotation_position="top left", annotation_font_size=9)
f1.update_layout(title="Events per 15 min by source (red = injected incidents)", height=360,
                 yaxis_title="events", **LAYOUT)

# b) alert score over time
f2 = go.Figure()
b = X[X.label == 0]
m = X[X.label == 1]
f2.add_trace(go.Scatter(x=b.win, y=b.rf_all_proba, mode="markers", name="benign window",
                        marker=dict(size=6, color=C_BENIGN, opacity=0.5), text=b.ip,
                        hovertemplate="%{text}<br>%{x}<br>RF prob %{y:.2f}<extra></extra>"))
f2.add_trace(go.Scatter(x=m.win, y=m.rf_all_proba, mode="markers", name="attack window (answer key)",
                        marker=dict(size=9, color=C_ATTACK, line=dict(color="white", width=1)),
                        text=m.ip + " " + m.incident_id,
                        hovertemplate="%{text}<br>%{x}<br>RF prob %{y:.2f}<extra></extra>"))
f2.add_hline(y=0.5, line_dash="dot", line_color=C_GREY, annotation_text="alert threshold 0.5")
f2.update_layout(title="Random Forest attack probability per (IP, 15-min) window", height=360,
                 yaxis_title="probability", **LAYOUT)

# c) incident timeline with a dropdown per detected incident
f3 = go.Figure()
shown = inc.head(14)
buttons = []
n_tr = 0
for k, (_, d) in enumerate(shown.iterrows()):
    t = tl[tl.det_incident == d.det_incident]
    for s in ["firewall", "auth", "web"]:
        g = t[t.source == s]
        f3.add_trace(go.Scatter(x=g.ts, y=g.stage.str[2:], mode="markers", name=s, visible=(k == 0),
                                legendgroup=s, showlegend=True,
                                marker=dict(size=9, color=SOURCE_COLORS[s], line=dict(color="white", width=1)),
                                text=(g.event + " | " + g.detail.astype(str).str[:70] + " | user=" +
                                      g.user.fillna("-") + " | link=" + g.link),
                                hovertemplate="%{x}<br>%{text}<extra></extra>"))
    label = f"{d.det_incident} {d.ip} [{d.priority}] -> {d.true_incident}"
    vis = [False] * (len(shown) * 3)
    vis[k * 3:(k + 1) * 3] = [True] * 3
    buttons.append(dict(label=label, method="update", args=[{"visible": vis}]))
f3.update_layout(title="Incident timeline - pick an incident", height=430,
                 updatemenus=[dict(buttons=buttons, x=0, y=1.18, xanchor="left", direction="down")],
                 yaxis=dict(categoryorder="array", categoryarray=[s[2:] for s in STAGE_ORDER]), **LAYOUT)
f3.update_layout(margin=dict(t=110, l=130))

# d) model comparison
f4 = go.Figure()
for metric, col in [("precision", C_FW), ("recall", C_AUTH), ("f1", C_ATTACK)]:
    f4.add_trace(go.Bar(y=res.model, x=res[metric], name=metric, orientation="h", marker_color=col,
                        hovertemplate="%{y}<br>" + metric + " %{x:.3f}<extra></extra>"))
f4.update_layout(barmode="group", title="Model comparison (cross-validated, window level)", height=460,
                 xaxis_range=[0, 1], yaxis_autorange="reversed", **LAYOUT)
f4.update_layout(margin=dict(l=230))

# e) feature importance
t12 = imp.head(12).iloc[::-1]
f5 = go.Figure(go.Bar(x=t12.values, y=t12.index, orientation="h", marker_color=[src_col(f) for f in t12.index],
                      hovertemplate="%{y}: %{x:.3f}<extra></extra>"))
f5.update_layout(title="Top features (blue firewall, orange auth, green web, grey cross-source)", height=400, **LAYOUT)
f5.update_layout(margin=dict(l=170))


def html_table(df, cols, rename=None):
    d = df[cols].rename(columns=rename or {})
    return d.to_html(index=False, border=0, classes="tbl", na_rep="-", float_format=lambda v: f"{v:.2f}")


kpis = [("Raw log lines", f"{int(q.raw_lines.sum()):,}"), ("Clean events", f"{len(ev):,}"),
        ("Injected incidents", summary["incidents_injected"]),
        ("Detected", f'{summary["incidents_detected"]} / {summary["incidents_injected"]}'),
        ("False-positive groups", summary["false_positive_groups"]),
        ("Median time to detect", f'{summary["median_minutes_to_detect"]:.0f} min'),
        ("Best F1 (RF, all sources)", f'{res.set_index("model").loc["RF - all 3 sources (correlated)", "f1"]:.2f}')]
kpi_html = "".join(f'<div class="kpi"><div class="v">{v}</div><div class="k">{k}</div></div>' for k, v in kpis)
inc_tab = html_table(inc, ["det_incident", "priority", "priority_score", "ip", "users", "first_alert", "stages",
                           "sources", "max_rule_score", "max_rf_proba", "pct_direct_ip_links", "true_incident"],
                     {"pct_direct_ip_links": "% direct IP links", "true_incident": "answer key"})
qual_tab = html_table(q.fillna("-"), ["source", "raw_lines", "malformed", "duplicates_removed", "missing_ip",
                                       "missing_user", "missing_bytes", "clean_rows", "timestamp_formats"])
rule_tab = html_table(rules, ["rule", "source", "weight", "meaning", "fired", "on_malicious", "on_benign"])
eval_tab = html_table(ie, ["incident_id", "scenario", "detected", "windows_alerted", "windows_total",
                           "minutes_to_detect", "rules_fired"])

parts = [f1.to_html(full_html=False, include_plotlyjs=True)] + \
        [f.to_html(full_html=False, include_plotlyjs=False) for f in (f2, f3, f4, f5)]
html = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Event Correlation Dashboard</title>
<style>
body{{font-family:"Segoe UI",Arial,sans-serif;margin:0;background:#f6f7f9;color:#191919}}
header{{background:#1f2a44;color:#fff;padding:18px 28px}} header h1{{margin:0;font-size:22px}}
header p{{margin:4px 0 0;color:#c9d1e0;font-size:13px}}
main{{max-width:1300px;margin:auto;padding:18px}}
.kpis{{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px}}
.kpi{{background:#fff;border-radius:10px;padding:12px 18px;flex:1;min-width:150px;box-shadow:0 1px 3px #0001}}
.kpi .v{{font-size:26px;font-weight:700}} .kpi .k{{font-size:12px;color:#666}}
.card{{background:#fff;border-radius:10px;padding:10px 14px;margin-bottom:16px;box-shadow:0 1px 3px #0001;overflow-x:auto}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:16px}} @media(max-width:900px){{.grid{{grid-template-columns:1fr}}}}
h2{{font-size:16px;margin:6px 0 10px}}
.tbl{{border-collapse:collapse;font-size:12px;width:100%}} .tbl th{{background:#eef1f6;text-align:left;padding:6px}}
.tbl td{{border-top:1px solid #eee;padding:5px 6px;vertical-align:top}}
</style></head><body>
<header><h1>Security Event Correlation Across Three Log Sources</h1>
<p>Firewall + Authentication + Web logs, joined by IP, account and 15-minute window. Synthetic data, 3 days, times in UTC.</p></header>
<main><div class="kpis">{kpi_html}</div>
<div class="card">{parts[0]}</div>
<div class="card"><h2>Prioritised incidents (rules OR Random Forest)</h2>{inc_tab}</div>
<div class="card">{parts[2]}</div>
<div class="card">{parts[1]}</div>
<div class="grid"><div class="card">{parts[3]}</div><div class="card">{parts[4]}</div></div>
<div class="card"><h2>Detection of each injected incident</h2>{eval_tab}</div>
<div class="card"><h2>Correlation rules</h2>{rule_tab}</div>
<div class="card"><h2>Data quality</h2>{qual_tab}</div>
</main></body></html>"""
(OUT / "dashboard.html").write_text(html, encoding="utf-8")
print(f"[5] {len(list(FIG.glob('*.png')))} figures in outputs/figures, dashboard -> outputs/dashboard.html")
