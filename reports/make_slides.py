"""Builds the presentation (PPTX) from the pipeline outputs.   python reports/make_slides.py"""
import json
from pathlib import Path

import pandas as pd
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt, Emu

ROOT = Path(__file__).resolve().parents[1]
OUT, FIG = ROOT / "outputs", ROOT / "outputs" / "figures"
res = pd.read_csv(OUT / "model_metrics.csv").set_index("model")
q = pd.read_csv(OUT / "data_quality_report.csv").set_index("source")
link = pd.read_csv(OUT / "identifier_linking.csv", index_col=0)
inc = pd.read_csv(OUT / "incidents_detected.csv")
S = json.loads((OUT / "summary.json").read_text())
rf = res.loc["RF - all 3 sources (correlated)"]

NAVY, INK, GREY, LIGHT = RGBColor(0x1F, 0x2A, 0x44), RGBColor(0x19, 0x19, 0x19), RGBColor(0x66, 0x66, 0x66), RGBColor(0xF3, 0xF5, 0xF8)
BLUE, ORANGE, AQUA, RED = RGBColor(0x25, 0x7D, 0xE0), RGBColor(0xF4, 0x72, 0x30), RGBColor(0x00, 0xB8, 0x94), RGBColor(0xEC, 0x46, 0x47)
FONT = "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
W, H = prs.slide_width, prs.slide_height
n_slide = [0]


def text(slide, x, y, w, h, s, size=18, bold=False, color=INK, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    lines = s if isinstance(s, list) else [s]
    for i, ln in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        r = p.add_run()
        r.text = ln
        r.font.size, r.font.bold, r.font.color.rgb, r.font.name = Pt(size), bold, color, FONT
    return tb


def bullets(slide, x, y, w, h, items, size=18, gap=8):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    for i, it in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        lead, rest = it if isinstance(it, tuple) else ("", it)
        r = p.add_run()
        r.text = "•  "
        r.font.size, r.font.color.rgb, r.font.name = Pt(size), BLUE, FONT
        if lead:
            r = p.add_run()
            r.text = lead
            r.font.size, r.font.bold, r.font.color.rgb, r.font.name = Pt(size), True, INK, FONT
        r = p.add_run()
        r.text = rest
        r.font.size, r.font.color.rgb, r.font.name = Pt(size), INK, FONT
    return tb


def box(slide, x, y, w, h, fill, line=None, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    s = slide.shapes.add_shape(shape, x, y, w, h)
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line:
        s.line.color.rgb = line
    else:
        s.line.fill.background()
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = 0.08
    s.shadow.inherit = False
    return s


def new(title, kicker=None, notes=None):
    n_slide[0] += 1
    s = prs.slides.add_slide(BLANK)
    box(s, 0, 0, W, Inches(0.12), NAVY, shape=MSO_SHAPE.RECTANGLE)
    if kicker:
        text(s, Inches(0.6), Inches(0.35), Inches(12), Inches(0.4), kicker.upper(), 12, True, BLUE)
    text(s, Inches(0.6), Inches(0.62), Inches(12.2), Inches(0.9), title, 30, True, NAVY)
    text(s, Inches(12.2), Inches(7.0), Inches(0.9), Inches(0.35), str(n_slide[0]), 11, color=GREY, align=PP_ALIGN.RIGHT)
    text(s, Inches(0.6), Inches(7.0), Inches(8), Inches(0.35), "Security Event Correlation Across Three Log Sources",
         11, color=GREY)
    if notes:
        s.notes_slide.notes_text_frame.text = notes
    return s


def pic(slide, name, x, y, w=None, h=None):
    return slide.shapes.add_picture(str(FIG / name), x, y, w, h)


def stat(slide, x, y, w, value, label, color=NAVY):
    box(slide, x, y, w, Inches(1.35), LIGHT)
    text(slide, x, y + Inches(0.12), w, Inches(0.7), value, 34, True, color, PP_ALIGN.CENTER)
    text(slide, x + Inches(0.1), y + Inches(0.8), w - Inches(0.2), Inches(0.5), label, 13, color=GREY, align=PP_ALIGN.CENTER)


# 1 ---------------------------------------------------------------------------- title
n_slide[0] += 1
s = prs.slides.add_slide(BLANK)
box(s, 0, 0, W, H, NAVY, shape=MSO_SHAPE.RECTANGLE)
for i, c in enumerate((BLUE, ORANGE, AQUA)):
    box(s, Inches(0.8 + i * 0.55), Inches(1.6), Inches(0.42), Inches(0.12), c, shape=MSO_SHAPE.RECTANGLE)
text(s, Inches(0.8), Inches(2.0), Inches(11.5), Inches(2.0),
     ["Security Event Correlation", "Across Three Log Sources"], 46, True, RGBColor(255, 255, 255))
text(s, Inches(0.8), Inches(3.9), Inches(11.5), Inches(0.8),
     "Firewall + Authentication + Web logs  ->  cleaning, correlation, detection and incident timelines",
     20, color=RGBColor(0xC9, 0xD1, 0xE0))
text(s, Inches(0.8), Inches(5.3), Inches(11.5), Inches(1.2),
     ["Mayuresh Khanvilkar", "CSA Mini Project  |  Case Study 17  |  [Roll No.]  |  [Guide name]"],
     18, color=RGBColor(255, 255, 255))
s.notes_slide.notes_text_frame.text = ("Introduce yourself and the case study. One-line pitch: attacks leave "
                                       "pieces of evidence in different logs; this project joins them into one story.")

# 2 ---------------------------------------------------------------------------- problem
s = new("Each log shows only part of the attack", "Problem statement",
        "Read the case study. Key point: every source alone looks only mildly suspicious. Only together do they "
        "show the attack chain.")
cols = [("Firewall log", BLUE, "Connections, ports, bytes", "'Many denied ports... large upload'"),
        ("Authentication log", ORANGE, "Logins, failures, accounts", "'80 failed logins, then one success'"),
        ("Web application log", AQUA, "HTTP requests, paths, status", "'SQL injection, HTTP 500, /export'")]
for i, (t, c, what, sees) in enumerate(cols):
    x = Inches(0.6 + i * 4.15)
    box(s, x, Inches(1.8), Inches(3.9), Inches(2.3), LIGHT)
    box(s, x, Inches(1.8), Inches(3.9), Inches(0.12), c, shape=MSO_SHAPE.RECTANGLE)
    text(s, x + Inches(0.25), Inches(2.05), Inches(3.5), Inches(0.5), t, 22, True, NAVY)
    text(s, x + Inches(0.25), Inches(2.6), Inches(3.5), Inches(0.5), what, 16, color=GREY)
    text(s, x + Inches(0.25), Inches(3.2), Inches(3.5), Inches(0.8), sees, 16, color=INK)
text(s, Inches(0.6), Inches(4.45), Inches(12), Inches(0.5), "What the case study asks us to do", 18, True, NAVY)
bullets(s, Inches(0.6), Inches(4.95), Inches(12.2), Inches(2), [
    "Normalise timestamps and common identifiers; join events by IP, account and time window",
    "Build incident timelines, derive correlated indicators, visualise event sequences",
    "Discuss missing data and correlation uncertainty; give evidence-based, prioritised recommendations"], 17, 4)

# 3 ---------------------------------------------------------------------------- pipeline
s = new("Five-step pipeline, one command: python run_all.py", "Approach",
        "Walk through the five scripts. Everything is reproducible with seed 42 and runs in under a minute.")
steps = [("1", "Noisy dataset", "3 log formats\n11 attacks\n9 noise types", BLUE),
         ("2", "Cleaning", "Parse, UTC time,\nnormalise IDs,\ndedupe", BLUE),
         ("3", "Correlation +\nfeatures", "Join IP/account/\ntime, 26 features\nper 15-min window", ORANGE),
         ("4", "Detection", "Rules + Isolation\nForest + Random\nForest, metrics", RED),
         ("5", "Visualisation", "Timelines,\ndashboard,\nreport", AQUA)]
for i, (n, t, d, c) in enumerate(steps):
    x = Inches(0.6 + i * 2.5)
    box(s, x, Inches(2.0), Inches(2.15), Inches(3.4), LIGHT)
    circ = box(s, x + Inches(0.75), Inches(2.25), Inches(0.62), Inches(0.62), c, shape=MSO_SHAPE.OVAL)
    text(s, x + Inches(0.75), Inches(2.3), Inches(0.62), Inches(0.5), n, 20, True, RGBColor(255, 255, 255), PP_ALIGN.CENTER)
    text(s, x + Inches(0.1), Inches(3.0), Inches(1.95), Inches(0.9), t.split("\n"), 18, True, NAVY, PP_ALIGN.CENTER)
    text(s, x + Inches(0.1), Inches(3.95), Inches(1.95), Inches(1.4), d.split("\n"), 14, color=GREY, align=PP_ALIGN.CENTER)
    if i < 4:
        a = s.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, x + Inches(2.17), Inches(3.5), Inches(0.3), Inches(0.35))
        a.fill.solid()
        a.fill.fore_color.rgb = GREY
        a.line.fill.background()
text(s, Inches(0.6), Inches(5.8), Inches(12), Inches(0.8),
     "Tools: Python, pandas, scikit-learn, matplotlib, Plotly (HTML dashboard), Streamlit (optional live app)",
     16, color=GREY)

# 4 ---------------------------------------------------------------------------- dataset
s = new("A synthetic dataset where we know the truth", "Step 1 - noisy dataset",
        "Why synthetic: real multi-source labelled logs are not public. Because we generate the data, we know "
        "exactly which events are attacks and can measure detection honestly. Benign look-alikes make the task harder.")
stat(s, Inches(0.6), Inches(1.75), Inches(2.4), f"{int(q.raw_lines.sum()):,}", "raw log lines")
stat(s, Inches(3.15), Inches(1.75), Inches(2.4), "3 days", "55 employees, 3 servers")
stat(s, Inches(5.7), Inches(1.75), Inches(2.4), "11", "injected incidents", RED)
bullets(s, Inches(0.6), Inches(3.4), Inches(7.6), Inches(3.6), [
    ("A  ", "Brute force -> login -> SQL injection -> exfiltration (x3)"),
    ("B  ", "Port scan -> web exploitation, dir brute force (x2)"),
    ("C  ", "Credential stuffing -> account misuse (x2)"),
    ("D  ", "Account takeover: clean foreign login at night -> bulk export (x2)"),
    ("E  ", "Low-and-slow brute force over 6 hours (x2)")], 17, 6)
box(s, Inches(8.6), Inches(1.75), Inches(4.15), Inches(5.0), LIGHT)
text(s, Inches(8.85), Inches(1.9), Inches(3.8), Inches(0.5), "Injected noise", 20, True, NAVY)
bullets(s, Inches(8.85), Inches(2.45), Inches(3.8), Inches(4.3), [
    "IST / UTC / -0500 time zones", "Syslog lines with no year", "Epoch + ISO timestamps",
    "jdoe / CORP\\jdoe / jdoe@corp", "Schema drift (user vs username)", "Missing IP, geo, bytes",
    "Duplicates + corrupt lines", "URL-encoded payloads", "75 s clock skew on web02"], 14, 3)

# 5 ---------------------------------------------------------------------------- cleaning
s = new("Cleaning: one schema, one clock (UTC)", "Step 2 - parsing & cleaning",
        "Explain the regex parsing, time-zone conversion and identifier normalisation. Emphasise: missing values "
        "are kept as NaN rather than guessed, and every problem is counted.")
pic(s, "fig1_data_quality.png", Inches(0.6), Inches(1.7), w=Inches(12.1))
bullets(s, Inches(0.6), Inches(4.75), Inches(6.1), Inches(2.2), [
    "Regex for firewall + web lines, JSON for auth; bad lines dropped",
    "Firewall IST -> UTC (minus 5 h 30 min), add missing year",
    "Usernames lower-cased, domain removed; '::ffff:' removed"], 16, 5)
bullets(s, Inches(6.9), Inches(4.75), Inches(6), Inches(2.2), [
    "Auth result words -> success / failure",
    "URL-decode paths so attack patterns match",
    f"Output: one table of {int(q.clean_rows.sum()):,} events: ts | source | ip | user | event | detail"], 16, 5)

# 6 ---------------------------------------------------------------------------- correlation
s = new("Correlation: joining by IP, account and time window", "Step 3 - correlation",
        "Two joins fill missing IPs. Each event gets a confidence label: observed, inferred from session, "
        "inferred from firewall, ambiguous, or missing. This is how we make correlation uncertainty visible.")
pic(s, "fig9_link_confidence.png", Inches(6.6), Inches(1.75), w=Inches(6.2))
bullets(s, Inches(0.6), Inches(1.8), Inches(5.8), Inches(5), [
    ("Account + time: ", f"web request with a user but no IP takes the IP of that user's last login in the "
     f"previous 60 min -> {int(link.loc['inferred_session', 'web'])} recovered"),
    ("Time + port: ", f"auth event with no IP is matched to the one firewall connection to the same service "
     f"within 5 s -> {int(link.loc['inferred_firewall', 'auth'])} recovered"),
    ("Ambiguous? ", f"Several candidates -> left unlinked ({int(link.loc['ambiguous', 'auth'])}), never guessed"),
    ("Then aggregate ", "per (IP, 15-minute window): 2,653 rows")], 16, 8)

# 7 ---------------------------------------------------------------------------- features
s = new("26 engineered features in four groups", "Step 3 - feature engineering",
        "Raw logs only have single events. The signal appears after aggregation, for example rolling failure "
        "counts over 1 h and 6 h. Cross-source features tell the model how many logs agree.")
groups = [("Firewall", BLUE, ["connections, denies", "deny ratio", "unique ports (scan)", "outbound MB (exfil)"]),
          ("Authentication", ORANGE, ["failures, successes", "distinct accounts (stuffing)", "fails in last 1 h / 6 h",
                                      "foreign / new-IP success"]),
          ("Web", AQUA, ["4xx / 5xx, error ratio", "SQLi / XSS / traversal hits", "admin-path probes, tool UA",
                         "export requests, MB"]),
          ("Cross-source", NAVY, ["sources active (1-3)", "internal vs external IP", "off-hours (local time)",
                                  "fail-then-success flag"])]
for i, (t, c, items) in enumerate(groups):
    x = Inches(0.6 + i * 3.1)
    box(s, x, Inches(1.85), Inches(2.9), Inches(4.4), LIGHT)
    box(s, x, Inches(1.85), Inches(2.9), Inches(0.12), c, shape=MSO_SHAPE.RECTANGLE)
    text(s, x + Inches(0.2), Inches(2.1), Inches(2.6), Inches(0.5), t, 21, True, NAVY)
    bullets(s, x + Inches(0.15), Inches(2.75), Inches(2.65), Inches(3.4), items, 15, 8)
text(s, Inches(0.6), Inches(6.4), Inches(12), Inches(0.5),
     f"Label = window overlaps an injected incident for that IP  ->  {S['malicious_windows']} attack windows out of "
     f"{S['windows']:,} ({S['malicious_windows'] / S['windows']:.1%}): highly imbalanced", 15, color=GREY)

# 8 ---------------------------------------------------------------------------- models
s = new("Detection: explainable rules plus machine learning", "Step 4 - detection model",
        "Rules: easy to explain, one sentence per alert. Isolation Forest: needs no labels. Random Forest: "
        "learns from labels. Cross-validation groups by IP so an attacker is never in both train and test.")
models = [("Correlation rules", "9 weighted rules, e.g. 'fail-then-success from outside', 'foreign login at night', "
           "'>=20 ports denied'. +2 bonus when 2+ sources agree. Alert if score >= 3.", BLUE),
          ("Isolation Forest", "Unsupervised anomaly score: no labels needed. 300 trees, 3% contamination.", ORANGE),
          ("Random Forest", "Supervised, class-balanced, 300 trees. Trained 4 ways: firewall only, auth only, web "
           "only, all sources. 5-fold CV grouped by IP (no leakage).", RED),
          ("Hybrid", "Alert if rules OR Random Forest: rules give the reason, the model gives recall.", AQUA)]
for i, (t, d, c) in enumerate(models):
    y = Inches(1.75 + i * 1.28)
    box(s, Inches(0.6), y, Inches(12.1), Inches(1.12), LIGHT)
    box(s, Inches(0.6), y, Inches(0.12), Inches(1.12), c, shape=MSO_SHAPE.RECTANGLE)
    text(s, Inches(0.95), y, Inches(3.0), Inches(1.12), t, 20, True, NAVY, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(4.0), y, Inches(8.5), Inches(1.12), d, 15, anchor=MSO_ANCHOR.MIDDLE)

# 9 ---------------------------------------------------------------------------- results
s = new("Correlating all three sources beats any single source", "Results",
        f"Firewall-only and web-only models raise hundreds of false alarms because benign traffic looks similar. "
        f"Combining sources gives F1 {rf.f1:.2f}. Isolation Forest ranks well but has low precision: rare is not "
        f"the same as malicious.")
pic(s, "fig5_model_comparison.png", Inches(0.4), Inches(1.8), w=Inches(8.9))
stat(s, Inches(9.6), Inches(1.75), Inches(3.2), f"{rf.f1:.2f}", "F1, RF with all 3 sources", RED)
stat(s, Inches(9.6), Inches(3.25), Inches(3.2), f"{res.loc['RF - firewall only'].f1:.2f} / {res.loc['RF - web only'].f1:.2f}",
     "F1, firewall-only / web-only")
stat(s, Inches(9.6), Inches(4.75), Inches(3.2), f"{rf.pr_auc:.2f}", "PR-AUC (all sources)")

# 10 --------------------------------------------------------------------------- confusion + PR
s = new("Fewer false alarms, high recall", "Results",
        "Confusion matrices: read the off-diagonal cells. RF all sources: only 4 false positives and 3 missed "
        "windows. The PR curve shows that only the all-source model keeps precision high at high recall.")
pic(s, "fig6_confusion_matrices.png", Inches(0.6), Inches(1.7), w=Inches(12.1))
pic(s, "fig8_pr_curves.png", Inches(0.6), Inches(4.75), h=Inches(2.25))
pic(s, "fig7_feature_importance.png", Inches(7.4), Inches(4.75), h=Inches(2.25))
text(s, Inches(4.2), Inches(5.0), Inches(3.1), Inches(2), ["Top features are rolling", "failure counts, then web",
                                                          "and firewall volumes:", "the model uses all 3 logs."],
     14, color=GREY)

# 11 --------------------------------------------------------------------------- timeline 1
s = new("One incident, three logs, one timeline", "Incident timeline - INC-01",
        "Tell the story left to right: SSH brute force (orange and blue rows), one successful login, then "
        "SQL injection in the web log under the same account, then large outbound transfers in the firewall log.")
pic(s, "fig3_timeline_inc01.png", Inches(0.5), Inches(1.65), w=Inches(12.3))
bullets(s, Inches(0.6), Inches(5.75), Inches(12.2), Inches(1.2), [
    "14:10-14:20  111 failed SSH logins (auth + firewall)  ->  14:20 success as manish.joshi  ->  14:31 SQLi, "
    "traversal, HTTP 500 (web)  ->  14:41 large outbound transfers (firewall)"], 15)

# 12 --------------------------------------------------------------------------- timeline 2
s = new("The attack no single log can see", "Incident timeline - INC-06 account takeover",
        "No failed logins at all, so a brute-force rule never fires. The evidence is the combination: foreign "
        "country + night + new IP for the user + bulk export + large egress.")
pic(s, "fig4_timeline_inc06.png", Inches(0.5), Inches(1.65), w=Inches(12.3))
bullets(s, Inches(0.6), Inches(5.75), Inches(12.2), Inches(1.2), [
    "Auth: 1 clean VPN login from a foreign country at 02:35 IST    Web: 28 /api/export and /reports/download    "
    "Firewall: 20-120 MB outbound"], 15)

# 13 --------------------------------------------------------------------------- incident-level
s = new(f"All {S['incidents_injected']} incidents detected, median {S['median_minutes_to_detect']:.0f} minutes",
        "Results - incident level",
        "Most false-positive groups come from employees who mistype their password 10 times; they are ranked "
        "Medium or Low. Real multi-stage attacks rank 1 to 7.")
stat(s, Inches(0.6), Inches(1.75), Inches(2.9), f"{S['incidents_detected']}/{S['incidents_injected']}", "incidents detected", RED)
stat(s, Inches(0.6), Inches(3.25), Inches(2.9), f"{S['median_minutes_to_detect']:.0f} min", "median time to detect")
stat(s, Inches(0.6), Inches(4.75), Inches(2.9), str(S["false_positive_groups"]), "false-positive groups (mostly Medium/Low)")
top = inc.head(10)
rows, cols = len(top) + 1, 5
tbl = s.shapes.add_table(rows, cols, Inches(3.8), Inches(1.75), Inches(8.95), Inches(4.4)).table
hdr = ["Priority", "IP", "Accounts", "Kill-chain stages", "Answer key"]
wid = [1.1, 1.65, 1.9, 3.1, 1.2]
for j, (h_, w_) in enumerate(zip(hdr, wid)):
    tbl.columns[j].width = Inches(w_)
    c = tbl.cell(0, j)
    c.text = h_
    c.fill.solid()
    c.fill.fore_color.rgb = NAVY
for i, (_, r) in enumerate(top.iterrows(), 1):
    vals = [r.priority, r.ip, str(r.users) if pd.notna(r.users) else "-",
            str(r.stages).replace("Credential access", "Cred.").replace("Reconnaissance", "Recon")
            .replace("Initial access", "Init.").replace("Exploitation", "Exploit").replace("Exfiltration", "Exfil"),
            r.true_incident.replace("FALSE POSITIVE", "False pos.")]
    for j, v in enumerate(vals):
        c = tbl.cell(i, j)
        c.text = v
        c.fill.solid()
        c.fill.fore_color.rgb = LIGHT if i % 2 else RGBColor(255, 255, 255)
for i in range(rows):
    for j in range(cols):
        for p in tbl.cell(i, j).text_frame.paragraphs:
            for r_ in p.runs:
                r_.font.size = Pt(11)
                r_.font.name = FONT
                r_.font.bold = i == 0
                r_.font.color.rgb = RGBColor(255, 255, 255) if i == 0 else (RED if r_.text == "High" else INK)
text(s, Inches(3.8), Inches(6.3), Inches(9), Inches(0.5), "Top 10 of 21 prioritised incidents "
     "(score = rule score + sources + kill-chain stages + RF probability)", 12, color=GREY)

# 14 --------------------------------------------------------------------------- dashboard
s = new("Interactive dashboard for the analyst", "Visualisation",
        "Demo: open outputs/dashboard.html. Show the KPI row, the event volume with red incident bands, the "
        "prioritised table, then choose an incident in the timeline drop-down. Optional: streamlit run dashboard_app.py.")
pic(s, "dashboard_top.png", Inches(0.6), Inches(1.65), w=Inches(6.0))
pic(s, "dashboard_timeline.png", Inches(6.8), Inches(1.65), w=Inches(6.0))
bullets(s, Inches(0.6), Inches(5.3), Inches(12.2), Inches(1.6), [
    "Single offline HTML file (Plotly): KPIs, volume by source, prioritised incidents, timeline with incident picker, "
    "model comparison, feature importance, data quality",
    "Optional live Streamlit app with filters by priority and source"], 15, 4)

# 15 --------------------------------------------------------------------------- uncertainty
s = new("Missing data and correlation uncertainty", "Discussion",
        "This slide answers the case-study requirement directly. The key idea: we never hide uncertainty. "
        "Each link carries a confidence label, and ambiguous links are left out.")
bullets(s, Inches(0.6), Inches(1.75), Inches(7.2), Inches(5.2), [
    ("Unlinkable events: ", f"{int(link.loc['missing', 'web'])} anonymous web requests have neither IP nor user "
     f"({link.loc['missing', 'web'] / link['web'].sum():.1%})"),
    ("Inferred links can be wrong: ", "'last login of this user' fails when one account is used from 2 places, "
     "which is exactly what happens in a takeover"),
    ("Clock problems: ", "a wrong time-zone assumption shifts the firewall by 5.5 h; web02's 75 s skew stays "
     "hidden inside a 15-min window"),
    ("Shared IPs: ", "NAT / VPN / DHCP mean one IP is not always one person"),
    ("Window size trade-off: ", "5 min gives sharp counts; 60 min mixes benign and attack events (rules F1 0.87 -> 0.74)")],
        15, 8)
pic(s, "fig11_window_sensitivity.png", Inches(8.0), Inches(1.9), w=Inches(4.8))

# 16 --------------------------------------------------------------------------- limitations
s = new("Limitations", "Discussion",
        "Be honest in the viva: the very high RF numbers are optimistic because the data is synthetic and "
        "there are only five attack types.")
bullets(s, Inches(0.6), Inches(1.8), Inches(12), Inches(5), [
    ("Synthetic data: ", "cleaner than reality, so the RF scores are optimistic"),
    ("Few incidents: ", "11 incidents, 5 types; supervised ML may miss new attack types (the 'closed world' problem)"),
    ("Hand-set thresholds: ", "e.g. 10 failures / 15 min; the forgotten-password false positives show how sensitive they are"),
    ("IP-centric: ", "no per-user windows, device IDs or impossible-travel speed"),
    ("Offline batch: ", "not tested as a real-time stream or against attackers who stay below the thresholds")], 18, 10)

# 17 --------------------------------------------------------------------------- recommendations
s = new("Prioritised security recommendations", "Recommendations",
        "P1 items stop or reveal most scenarios. Mention which scenario each recommendation addresses.")
recs = [("P1", RED, "Centralise logs in a SIEM, store UTC, enforce NTP, log the real client IP (X-Forwarded-For)"),
        ("P1", RED, "MFA + lockout / rate limiting on VPN, SSH and web portal (stops scenarios A, C, D)"),
        ("P1", RED, "Deploy the high-precision correlation rules: fail-then-success, foreign night login, large egress"),
        ("P2", ORANGE, "WAF + input validation: SQLi / XSS / traversal reached the application"),
        ("P2", ORANGE, "Data-loss controls: limit bulk export endpoints, alert on large egress to new destinations"),
        ("P2", ORANGE, "Triage by priority score; allow-list the known monitor and crawler"),
        ("P3", BLUE, "Retrain the model with analyst verdicts; keep Isolation Forest as a safety net"),
        ("P3", BLUE, "Put SSH behind the VPN; block the scanned ports at the edge")]
for i, (p_, c, t) in enumerate(recs):
    y = Inches(1.7 + i * 0.64)
    b = box(s, Inches(0.6), y, Inches(0.75), Inches(0.5), c)
    text(s, Inches(0.6), y, Inches(0.75), Inches(0.5), p_, 15, True, RGBColor(255, 255, 255), PP_ALIGN.CENTER,
         MSO_ANCHOR.MIDDLE)
    text(s, Inches(1.55), y, Inches(11.2), Inches(0.5), t, 17, anchor=MSO_ANCHOR.MIDDLE)

# 18 --------------------------------------------------------------------------- conclusion
s = new("Conclusion", "Summary",
        "Summarise the three take-aways, then invite questions.")
take = [("Cleaning first. ", "Time zones, identifiers and duplicates must be fixed before any join works."),
        ("Correlation is the signal. ", f"F1 rises from {res.loc['RF - firewall only'].f1:.2f} / "
         f"{res.loc['RF - web only'].f1:.2f} (single source) to {rf.f1:.2f} (all sources); "
         f"{S['incidents_detected']}/{S['incidents_injected']} incidents found."),
        ("Show uncertainty. ", "Confidence labels on every inferred link keep the analysis honest when data is missing."),
        ("Future work: ", "user-centric and impossible-travel features, streaming detection, real datasets.")]
bullets(s, Inches(0.6), Inches(1.8), Inches(12), Inches(4), take, 20, 14)
box(s, Inches(0.6), Inches(5.6), Inches(12.1), Inches(1.1), NAVY)
text(s, Inches(0.6), Inches(5.6), Inches(12.1), Inches(1.1), "Thank you  |  Questions?", 28, True,
     RGBColor(255, 255, 255), PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE)

out = ROOT / "reports" / "Presentation_Security_Event_Correlation.pptx"
prs.save(out)
print("saved", out, "-", n_slide[0], "slides")
