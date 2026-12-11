"""Builds the paper-style final report (DOCX) from the pipeline outputs.   python reports/make_report.py"""
import json
from pathlib import Path

import pandas as pd
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, Cm, RGBColor

ROOT = Path(__file__).resolve().parents[1]
OUT, FIG = ROOT / "outputs", ROOT / "outputs" / "figures"
res = pd.read_csv(OUT / "model_metrics.csv").set_index("model")
q = pd.read_csv(OUT / "data_quality_report.csv").set_index("source")
link = pd.read_csv(OUT / "identifier_linking.csv", index_col=0)
ie = pd.read_csv(OUT / "incident_evaluation.csv")
inc = pd.read_csv(OUT / "incidents_detected.csv")
rules = pd.read_csv(OUT / "rule_hits.csv")
sens = pd.read_csv(OUT / "window_sensitivity.csv")
imp = pd.read_csv(OUT / "feature_importance.csv", index_col=0)["importance"]
S = json.loads((OUT / "summary.json").read_text())
gt = pd.read_csv(ROOT / "data" / "ground_truth" / "incidents.csv")

rf, ru, iso, hy = (res.loc["RF - all 3 sources (correlated)"], res.loc["Correlation rules"],
                   res.loc["Isolation Forest (unsupervised)"], res.loc["Hybrid (rules OR RF)"])
fp_inc = inc[inc.true_incident == "FALSE POSITIVE"]
raw_total = int(q.raw_lines.sum())

doc = Document()
sec = doc.sections[0]
sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
for m in ("left_margin", "right_margin"):
    setattr(sec, m, Cm(2.2))
sec.top_margin = sec.bottom_margin = Cm(2.0)

st = doc.styles["Normal"]
st.font.name = "Times New Roman"
st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
st.font.size = Pt(11)
st.paragraph_format.space_after = Pt(4)
st.paragraph_format.line_spacing = 1.12
for lvl, size in ((1, 13), (2, 11.5)):
    h = doc.styles[f"Heading {lvl}"]
    h.font.name = "Times New Roman"
    h.element.rPr.rFonts.set(qn("w:asciiTheme"), "")
    h.font.size = Pt(size)
    h.font.bold = True
    h.font.italic = lvl == 2
    h.font.color.rgb = RGBColor(0x1F, 0x2A, 0x44)
    h.paragraph_format.space_before = Pt(10 if lvl == 1 else 6)
    h.paragraph_format.space_after = Pt(4)

fig_no, tab_no = [0], [0]


def para(text, bold_lead=None, align=WD_ALIGN_PARAGRAPH.JUSTIFY, italic=False, size=None):
    p = doc.add_paragraph()
    p.alignment = align
    if bold_lead:
        r = p.add_run(bold_lead)
        r.bold = True
    r = p.add_run(text)
    r.italic = italic
    if size:
        r.font.size = Pt(size)
    return p


def bullets(items, style="List Bullet"):
    for it in items:
        p = doc.add_paragraph(style=style)
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        if isinstance(it, tuple):
            p.add_run(it[0]).bold = True
            p.add_run(it[1])
        else:
            p.add_run(it)


def figure(name, caption, width=16):
    fig_no[0] += 1
    doc.add_picture(str(FIG / name), width=Cm(width))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(f"Fig. {fig_no[0]}. ")
    r.bold = True
    r.font.size = Pt(9.5)
    r = p.add_run(caption)
    r.font.size = Pt(9.5)
    return fig_no[0]


def shade(cell, hexcolor):
    tcPr = cell._tc.get_or_add_tcPr()
    s = OxmlElement("w:shd")
    s.set(qn("w:val"), "clear")
    s.set(qn("w:color"), "auto")
    s.set(qn("w:fill"), hexcolor)
    tcPr.append(s)


def table(df, caption, widths=None, fs=8.5):
    tab_no[0] += 1
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    r = p.add_run(f"TABLE {tab_no[0]}. ")
    r.bold = True
    r.font.size = Pt(9.5)
    r = p.add_run(caption)
    r.font.size = Pt(9.5)
    t = doc.add_table(rows=1, cols=len(df.columns))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, c in enumerate(df.columns):
        cell = t.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(str(c))
        run.bold = True
        run.font.size = Pt(fs)
        shade(cell, "DCE3EF")
    for _, row in df.iterrows():
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run("-" if pd.isna(v) else (f"{v:.3f}" if isinstance(v, float) else str(v)))
            run.font.size = Pt(fs)
    if not widths:
        widths = [16.6 / len(df.columns)] * len(df.columns)
    t.autofit = False
    grid = t._tbl.tblGrid
    for i, gc in enumerate(grid.findall(qn("w:gridCol"))):
        gc.set(qn("w:w"), str(int(widths[i] * 567)))
    for row in t.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return tab_no[0]


# ============================================================================ title block
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("Correlating Firewall, Authentication and Web Application Logs for Multi-Stage Attack "
              "Detection: A Feature-Engineering and Machine-Learning Approach")
r.bold = True
r.font.size = Pt(16)
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run("Mayuresh Khanvilkar").bold = True
p.add_run("\n[Roll No.]  |  [Department / College]  |  [Guide / Faculty name]\n"
          "Mini Project - Case Study 17: Security Event Correlation Across Three Log Sources").font.size = Pt(10)

para(f"Organisations often store firewall, authentication and web application logs in separate systems. "
     f"Each source shows only one part of an attack, so an analyst who looks at one source at a time can miss "
     f"multi-stage intrusions. This paper builds a complete, reproducible log-correlation pipeline. We generate a "
     f"noisy synthetic dataset of {raw_total:,} raw log lines over three days, with {len(gt)} injected incidents "
     f"from five attack scenarios, along with realistic data problems: mixed time zones and formats, schema "
     f"drift, missing fields, duplicates, malformed lines and clock skew. The logs are parsed, normalised to UTC "
     f"and to common identifiers, and joined by IP address, account and time window. Missing IP addresses are "
     f"recovered from session and firewall context, and each recovered value carries a confidence label. "
     f"Twenty-six features are aggregated per (IP, 15-minute) window and scored by nine correlation rules, an "
     f"Isolation Forest and a Random Forest. With all three sources, the Random Forest reaches an F1 of "
     f"{rf.f1:.2f} (precision {rf.precision:.2f}, recall {rf.recall:.2f}). Models restricted to firewall-only or "
     f"web-only data reach F1 of {res.loc['RF - firewall only'].f1:.2f} and {res.loc['RF - web only'].f1:.2f}. "
     f"A hybrid of rules and Random Forest detects all {S['incidents_detected']} incidents, with a median time "
     f"to detect of {S['median_minutes_to_detect']:.0f} minutes, and builds a prioritised, cross-source timeline "
     f"for each incident. We discuss missing data, correlation uncertainty and limitations, and give prioritised "
     f"security recommendations.", bold_lead="Abstract - ", italic=False, size=10)
para("log correlation, SIEM, feature engineering, anomaly detection, Isolation Forest, Random Forest, "
     "incident timeline, data quality", bold_lead="Keywords - ", size=10)

# ============================================================================ 1 introduction
doc.add_heading("I. Introduction", 1)
para("A typical intrusion leaves traces in more than one place. Password guessing appears in the "
     "authentication log. The network connections appear in the firewall log. What the attacker does after "
     "logging in, such as SQL injection, directory probing or bulk downloads, appears in the web server log. "
     "When these logs sit in separate systems, every source on its own looks only mildly suspicious: a few "
     "failed logins, some denied ports, a burst of HTTP 500 errors. The attack story only appears when the "
     "events are put on one timeline and linked by a common identifier.")
para("The case study describes this problem: a company keeps firewall, authentication and web application "
     "logs separately, and its analysts struggle to correlate them. The required work is to normalise "
     "timestamps and identifiers, join events by IP, account and time window, build incident timelines, derive "
     "correlated indicators, visualise event sequences, and discuss missing data and correlation uncertainty. "
     "The syllabus focus is log aggregation, parsing, feature engineering and data aggregation.")
para("This paper makes four contributions:", bold_lead="")
bullets([("A noisy, labelled synthetic dataset ", "of three log sources, with five attack scenarios and nine "
          "kinds of injected data-quality problems, generated by one seeded script."),
         ("A cleaning and correlation pipeline ", "that converts all timestamps to UTC, normalises identifiers, "
          "and recovers missing IP addresses through account and time-window joins. Each recovered value carries "
          "an explicit confidence label."),
         ("A comparison of detectors ", "(rules, Isolation Forest, and Random Forest with one source or all "
          "sources) using leakage-free, IP-grouped cross-validation. The comparison measures how much "
          "correlation adds."),
         ("Analyst-facing outputs: ", "prioritised incidents, kill-chain timelines and an interactive dashboard.")])

# ============================================================================ 2 background
doc.add_heading("II. Background and Related Work", 1)
para("NIST SP 800-92 describes log management as collecting, normalising, storing and analysing logs from "
     "many sources, and names inconsistent timestamps and formats as a main obstacle [1]. Security Information "
     "and Event Management (SIEM) systems implement this idea with correlation rules: a condition over "
     "several events, often from different sources, inside a time window. Valeur et al. describe alert "
     "correlation as a chain of steps: normalisation, fusion, verification, thread reconstruction and "
     "prioritisation [5]. Our pipeline follows the same structure at a smaller scale.")
para("The intrusion kill chain [6] and MITRE ATT&CK [4] give a common vocabulary for attack stages: "
     "reconnaissance, credential access, initial access, exploitation or collection, and exfiltration. We use "
     "these stages to label events on the incident timeline. For machine learning we use Isolation Forest [2], "
     "an unsupervised method that isolates rare points with random splits, and Random Forest [3], a "
     "supervised ensemble of decision trees, both through scikit-learn [7]. Sommer and Paxson warn that "
     "machine learning for intrusion detection often fails outside the closed world of its training data [8]. "
     "We return to this point in the limitations. Because attacks are rare, we report precision-recall "
     "metrics instead of accuracy [9].")

# ============================================================================ 3 dataset
doc.add_heading("III. Synthetic Dataset", 1)
para("Real labelled logs that span three linked sources are rarely public, so we generate a synthetic "
     "dataset in which the ground truth is known exactly. The script s1_generate_data.py (random seed 42) "
     "simulates three days (2-4 November 2026) for a company with 55 employees, a web application, an SSH "
     "server, a VPN gateway and a database.")
doc.add_heading("A. Benign activity", 2)
bullets(["Employees log in during Indian office hours, either from office workstations (10.20.x.x) or, for "
         "about 30% of staff, over VPN from home. They then browse the web application.",
         "About 420 anonymous internet visitors browse the public site.",
         "Benign look-alikes make the problem harder on purpose. Employees who forget their password produce "
         "5-11 failures before a success. Internet scanners hit a few blocked ports. A search crawler makes "
         "hundreds of requests. An internal health monitor calls /health every two minutes."])
doc.add_heading("B. Injected attack scenarios", 2)
scen = gt.groupby("scenario")["incident_id"].apply(lambda s: ", ".join(s)).reset_index()
scen.columns = ["Scenario", "Incidents"]
table(scen, "Injected attack scenarios (answer key used only for evaluation).", widths=[11, 5])
para("Scenarios A and C span all three sources. Scenario D, the account takeover, is the hardest case for "
     "siloed analysis. It contains no failed logins: the authentication log shows one successful VPN login, "
     "the web log shows ordinary-looking export requests, and the firewall shows large outbound transfers. "
     "Only the combination (foreign country, night time, new IP for the user, then bulk download) is "
     "suspicious. Scenario E, low-and-slow brute force, spreads one to three failures per window over six "
     "hours, so no single window looks alarming.")
doc.add_heading("C. Injected noise", 2)
bullets([("Time zones and formats: ", "firewalls log local IST time with no zone. FW-EDGE-02 uses syslog "
          "format with no year. Authentication logs mix epoch seconds, ISO-8601 'Z' and '+05:30'. Web server "
          "web02 logs in -0500 and its clock runs 75 s fast."),
         ("Identifiers: ", "usernames appear as jdoe, JDoe, CORP\\jdoe and jdoe@corp.example. About 1% of IPs "
          "are IPv4-mapped IPv6 (::ffff:a.b.c.d)."),
         ("Schema drift: ", "about 12% of authentication records use username/ip keys instead of user/src_ip. "
          "Result values vary (SUCCESS, OK, Failed, DENIED)."),
         ("Missing values: ", "about 5% of web requests have no client IP (lost behind the load balancer). "
          "About 4% of authentication events have no IP, about 6% have no country, and about 3% of firewall "
          "and web lines have no byte count."),
         ("Duplicates and corruption: ", "about 2% of lines are delivered twice and about 0.3% are truncated."),
         ("Encoding: ", "attack payloads are partly URL-encoded (%27, %3C) to evade naive matching.")])

# ============================================================================ 4 methodology
doc.add_heading("IV. Methodology", 1)
para("The pipeline has five stages, and each stage is one script in src/: (1) generate, (2) parse and "
     "clean, (3) correlate and engineer features, (4) detect and evaluate, (5) visualise. One command, "
     "python run_all.py, runs the whole pipeline in under a minute.")
doc.add_heading("A. Parsing, cleaning and normalisation", 2)
para("Each source is parsed with a regular expression or a JSON parser. Lines that do not match are counted "
     "as malformed and dropped. All timestamps are converted to timezone-aware UTC. For the firewalls, 5 h 30 "
     "min is subtracted, and FW-EDGE-02 receives the collection year. Usernames are lower-cased and the domain "
     "prefix and suffix are removed. The '::ffff:' prefix is removed from IPs, result words are mapped to "
     "success or failure, and web paths are URL-decoded twice. Exact duplicates are removed after parsing, so "
     "that duplicates written in different formats are also caught. Missing values are kept as NaN rather than "
     "guessed. The three tables are then stacked into one unified event schema: ts, source, ip, user, event, "
     "detail, status, bytes.")
qq = q.reset_index()[["source", "raw_lines", "malformed", "duplicates_removed", "missing_ip", "missing_bytes",
                      "clean_rows"]].fillna("-")
qq["missing_bytes"] = qq["missing_bytes"].map(lambda v: v if v == "-" else int(v))
qq.columns = ["Source", "Raw lines", "Malformed", "Duplicates", "Missing IP", "Missing bytes", "Clean rows"]
table(qq, "Data-quality issues found and handled during cleaning.")
figure("fig1_data_quality.png", "Data-quality problems per source.")

doc.add_heading("B. Correlation: joining by IP, account and time window", 2)
para("The IP address is the main join key because all three sources record it. Two joins fill IPs that "
     "are missing, and every event is tagged with how its IP was obtained:")
bullets([("Account + time join (web to auth): ", f"a web request that has a username but no IP takes the IP "
          f"of that user's most recent successful login in the previous 60 minutes (pandas merge_asof). This "
          f"recovered {int(link.loc['inferred_session', 'web'])} of the "
          f"{int(link.loc['inferred_session', 'web'] + link.loc['missing', 'web'])} web requests without an IP. "
          f"The remaining {int(link.loc['missing', 'web'])} are anonymous and cannot be linked."),
         ("Time + service join (auth to firewall): ", f"an authentication event without an IP is matched to "
          f"inbound firewall connections to the same service port within 5 seconds. The IP is accepted only if "
          f"exactly one candidate exists ({int(link.loc['inferred_firewall', 'auth'])} recovered). When several "
          f"sources connect at the same moment, the event is marked ambiguous "
          f"({int(link.loc['ambiguous', 'auth'])} events) and left unlinked rather than guessed.")])
figure("fig9_link_confidence.png", "How each event obtained its IP address: the correlation confidence.", 14)

doc.add_heading("C. Feature engineering and aggregation", 2)
para("Events are aggregated per (IP, 15-minute window), which gives 2,653 windows. These are the units we "
     "classify. Twenty-six features are computed in four groups:")
bullets([("Firewall: ", "connections, denies, deny ratio, unique destination ports, outbound MB."),
         ("Authentication: ", "failures, successes, distinct accounts tried, successes from a foreign country, "
          "successes from an IP that is new for the user, and failures in the previous 1 h and 6 h (rolling "
          "windows that capture slow attacks and 'fail then succeed')."),
         ("Web: ", "requests, 4xx and 5xx counts and error ratio, attack-payload matches (SQLi, XSS, path "
          "traversal), admin-path probes, export or download requests, attack-tool user agents (sqlmap, Nikto, "
          "curl, python-requests), unique paths, MB downloaded."),
         ("Cross-source context: ", "number of sources active in the window (1-3), internal or external IP, "
          "and off-hours in local time.")])
para(f"A window is labelled malicious when its IP is an attacker IP from the answer key and the window overlaps "
     f"that incident's time span. This gives {S['malicious_windows']} malicious windows out of {S['windows']:,} "
     f"({S['malicious_windows'] / S['windows']:.1%}), a strongly imbalanced problem.")

doc.add_heading("D. Detection models", 2)
para("Correlation rules. ", bold_lead=None)
doc.paragraphs[-1].runs[0].bold = True
doc.paragraphs[-1].add_run("Nine readable rules (Table 3) each add a weight to a window score. Two points are "
                           "added when the rules that fire come from two or more different sources, which is "
                           "the correlation bonus. A window raises an alert when its score is 3 or more. "
                           "Rule R2 ignores internal office IPs, because forgotten passwords at the office are "
                           "common and harmless.")
rt = rules[["rule", "source", "weight", "meaning", "on_malicious", "on_benign"]].copy()
rt.columns = ["Rule", "Source", "Weight", "Condition", "Fired (attack)", "Fired (benign)"]
table(rt, "Correlation rules and how often each fired.", widths=[3.4, 2, 1.5, 6.0, 1.6, 1.6])
para("", bold_lead="Isolation Forest. ")
doc.paragraphs[-1].add_run("Trained without labels on standardised features (300 trees, 3% contamination). "
                           "This is what a team without labelled attacks can use.")
para("", bold_lead="Random Forest. ")
doc.paragraphs[-1].add_run("300 trees, maximum depth 8, class-balanced weights. To measure the value of "
                           "correlation, the same model is trained four times: on firewall features only, "
                           "authentication only, web only, and all sources. Scores are out-of-fold predictions "
                           "from 5-fold StratifiedGroupKFold grouped by IP, so an attacker's windows are never "
                           "split between training and test folds. This prevents leakage.")
para("", bold_lead="Hybrid. ")
doc.paragraphs[-1].add_run("An alert is raised when the rules OR the Random Forest (probability 0.5 or more) "
                           "fire. The rules supply explainability and the model supplies recall.")
doc.add_heading("E. Incident building and prioritisation", 2)
para("Alerted windows from the same IP that are less than 2 hours apart are merged into one incident. For "
     "each incident, the pipeline pulls every related event from the three sources: events from the same IP, "
     "plus events of the compromised account that have no IP. It sorts them into one timeline and tags each "
     "event with a kill-chain stage and a link type (direct IP, inferred IP, or account only). The priority "
     "score is the maximum rule score + 3 × the number of sources + 2 × the number of kill-chain stages + "
     "5 × the maximum RF probability. It is banded into High (above 22), Medium (above 12) and Low.")

# ============================================================================ 5 results
doc.add_heading("V. Results", 1)
doc.add_heading("A. Window-level detection", 2)
mt = res.reset_index()[["model", "precision", "recall", "f1", "roc_auc", "pr_auc", "tp", "fp", "fn"]]
mt.columns = ["Model", "Precision", "Recall", "F1", "ROC-AUC", "PR-AUC", "TP", "FP", "FN"]
table(mt, "Detection performance on (IP, 15-min) windows (cross-validated).",
      widths=[5.0, 1.7, 1.5, 1.4, 1.7, 1.7, 1.2, 1.2, 1.2])
figure("fig5_model_comparison.png", "F1 by model. The red bars use all three sources.", 14)
para(f"Table 4 and Fig. {fig_no[0]} give the main result. A model that sees only one source is weak. The "
     f"firewall-only and web-only Random Forests reach F1 of {res.loc['RF - firewall only'].f1:.2f} and "
     f"{res.loc['RF - web only'].f1:.2f}: they raise more than 500 false alarms each, because benign "
     f"visitors, the crawler and the monitor produce similar network and web traffic. Authentication is the "
     f"most informative single source (F1 {res.loc['RF - auth only'].f1:.2f}), but it misses the exploitation "
     f"and exfiltration stages and the port-scan scenario. With all three sources correlated, the Random "
     f"Forest reaches F1 {rf.f1:.2f}, ROC-AUC {rf.roc_auc:.3f} and PR-AUC {rf.pr_auc:.3f}, with only "
     f"{int(rf.fp)} false-positive windows. The hand-written correlation rules reach F1 {ru.f1:.2f} with "
     f"precision {ru.precision:.2f}. They are less sensitive than the model, but every alert can be explained "
     f"in one sentence. The unsupervised Isolation Forest ranks windows well (ROC-AUC {iso.roc_auc:.2f}), but "
     f"its alerts are noisy (precision {iso.precision:.2f}): 'rare' is not the same as 'malicious'. The crawler "
     f"and the monitor are rare and harmless.")
figure("fig6_confusion_matrices.png", "Confusion matrices of the four main detectors.")
figure("fig8_pr_curves.png", "Precision-recall curves. Only the all-source model keeps high precision at "
       "high recall.", 11)
doc.add_heading("B. Which indicators matter", 2)
para(f"Fig. {fig_no[0] + 1} shows the Random Forest feature importances. The rolling failure counts "
     f"(auth_fail_1h, auth_fail_6h) rank highest. They are derived features: the raw logs contain only "
     f"single login events, and the attack signal appears only after aggregation over time. The next features "
     f"come from the web source (requests, MB downloaded, export requests) and the firewall source (outbound "
     f"MB, unique ports). This confirms that the model combines evidence from all three sources.")
figure("fig7_feature_importance.png", "Top-12 Random Forest features, coloured by log source.", 13)
doc.add_heading("C. Incident-level detection and timelines", 2)
ev_t = ie[["incident_id", "scenario", "detected", "windows_alerted", "windows_total", "minutes_to_detect"]].copy()
ev_t["scenario"] = ev_t["scenario"].str.slice(0, 48)
ev_t["minutes_to_detect"] = ev_t["minutes_to_detect"].round().astype("Int64")
ev_t.columns = ["Incident", "Scenario", "Detected", "Windows alerted", "Windows total", "Min. to detect"]
table(ev_t, "Detection of each injected incident by the hybrid detector.", widths=[1.8, 7, 1.6, 2, 2, 2])
para(f"The hybrid detector found all {S['incidents_detected']} of the {S['incidents_injected']} injected "
     f"incidents (Table 5). The median time to detect was {S['median_minutes_to_detect']:.0f} minutes from the "
     f"start of the attack, which is at most one window. The pipeline produced {S['detected_incident_groups']} "
     f"incident groups, so {S['false_positive_groups']} were false positives. All but one of these were rated "
     f"Medium or Low, and most come from one benign pattern: an employee who mistypes a password ten or more "
     f"times and then succeeds (rule R1). The true multi-stage attacks (scenarios A, C and D) were ranked first "
     f"to seventh, all with High priority.")
figure("fig3_timeline_inc01.png", "Reconstructed timeline of INC-01. Firewall, authentication and web events "
       "are joined on IP and account and placed on kill-chain stages.")
para(f"Fig. {fig_no[0]} shows the value of correlation for one incident. Dozens of SSH connections and failed "
     f"logins (credential access) are followed by one successful login (initial access). Ten minutes later, "
     f"SQL-injection and path-traversal requests appear in the web log under the same account (exploitation), "
     f"and the firewall then records large outbound transfers (exfiltration). No single log contains this "
     f"sequence.")
figure("fig4_timeline_inc06.png", "INC-06, account takeover: no failed logins. A single foreign VPN login at "
       "night is followed by bulk exports and large outbound transfers.")
doc.add_heading("D. Sensitivity to the correlation window", 2)
sw = sens[["window", "windows", "malicious", "rules_precision", "rules_recall", "rules_f1", "rf_f1"]].copy()
sw.columns = ["Window", "Rows", "Malicious", "Rules P", "Rules R", "Rules F1", "RF F1"]
table(sw, "Effect of the window size.")
para("Smaller windows give the rules sharper counts and higher precision. Larger windows mix benign and "
     "malicious events and add false positives, for example the morning logins of a forgetful employee. The "
     "Random Forest is fairly stable across window sizes because its rolling 1 h and 6 h features already "
     "carry the longer context. Fifteen minutes is a reasonable compromise between the number of alerts and "
     "time to detect. The numbers in different rows are not strictly comparable, because the unit of "
     "classification changes with the window size.")

# ============================================================================ 6 discussion
doc.add_heading("VI. Discussion: Missing Data and Correlation Uncertainty", 1)
bullets([("Missing identifiers cost evidence. ", f"{int(link.loc['missing', 'web'])} web requests "
          f"({link.loc['missing', 'web'] / link['web'].sum():.1%}) have neither an IP nor a user and are "
          f"invisible to IP-based correlation. If an attacker's exploitation requests fall in this group, the "
          f"timeline loses that stage. Preserving X-Forwarded-For at the load balancer would remove this gap."),
         ("Inferred links are probabilistic. ", "An IP recovered from the 'latest login in the last 60 minutes' "
          "is usually right, but it can be wrong when one account is used from two places at once, which is "
          "exactly what happens during an account takeover. For this reason, every timeline event carries its "
          "link type, and the incident table reports the share of direct-IP links (95-100% for all detected "
          "incidents)."),
         ("Ambiguity is reported, not guessed. ", "Two authentication events had several firewall candidates "
          "within 5 seconds. Picking one would create false links, so they are left unlinked."),
         ("Clock skew and time zones. ", "A wrong zone assumption would shift the firewall by 5.5 hours and "
          "break every join. Explicit UTC conversion fixes this. The unknown 75-second fast clock on web02 "
          "cannot be fixed from the data alone. It is small compared with the 15-minute window, so it rarely "
          "moves an event into another window, but it can reorder events on a fine-grained timeline. NTP "
          "synchronisation is the proper fix."),
         ("Shared and changing IPs. ", "NAT, VPN gateways and DHCP mean that one IP is not always one actor, "
          "and one actor can use several IPs. Joining on the account as well as the IP reduces, but does not "
          "remove, this uncertainty."),
         ("Duplicates versus real repeats. ", "Exact-duplicate removal may delete two genuine identical events "
          "in the same second. At one-second resolution this is rare, but it slightly under-counts bursts.")])

# ============================================================================ 7 limitations
doc.add_heading("VII. Limitations", 1)
bullets(["The data is synthetic. Attack and benign behaviour come from our own generator, so the patterns are "
         "cleaner than in real logs, and the very high Random Forest scores are optimistic. Real deployments "
         "should expect lower precision.",
         "There are only eleven incidents and five scenario types. The supervised model learns these specific "
         "patterns and may miss new attack types, which is the 'closed world' problem [8]. This is why rules and "
         "unsupervised scoring remain in the hybrid.",
         "Rule thresholds (for example, 10 failures in 15 minutes) were set by hand for this environment, and "
         "the forgotten-password false positives show how sensitive they are.",
         "Entities are IPs only. User-centric windows, device identifiers and geo-velocity (impossible travel) "
         "were not modelled.",
         "Evaluation is offline over three days. Streaming operation, alert fatigue over months, and "
         "adversaries who deliberately stay below thresholds were not tested."])

# ============================================================================ 8 recommendations
doc.add_heading("VIII. Prioritised Security Recommendations", 1)
recs = [("P1 - Centralise and normalise logs. ", "Forward all three sources to one SIEM or data lake, store "
         "UTC timestamps, enforce NTP on every device, and log the real client IP (X-Forwarded-For) at the load "
         "balancer. Without this, no correlation is possible."),
        ("P1 - Enforce MFA and account lockout. ", "Brute force (A), credential stuffing (C) and account "
         "takeover (D) all depend on a password alone. MFA on VPN, SSH and the web portal blocks all three. Add "
         "rate limiting or progressive lockout per IP and per account."),
        ("P1 - Deploy cross-source correlation rules. ", "Start with R2 (fail then success from outside), R5 "
         "(foreign or new-IP login at night) and R7 (large outbound transfer). These have the highest precision "
         "and cover the most damaging stages."),
        ("P2 - Put a WAF in front of the web application ", "and fix input validation. SQLi, XSS and traversal "
         "payloads reached the application and returned HTTP 500 errors."),
        ("P2 - Data-loss controls. ", "Limit bulk export endpoints (/api/export?all=true) by role and volume, "
         "and alert on large egress to new destinations."),
        ("P2 - Triage by priority score. ", "Review High incidents first, and use the timeline view to confirm "
         "or dismiss each one. Add allow-lists for known benign sources (monitor, crawler) to cut noise."),
        ("P3 - Close the loop with ML. ", "Use analyst verdicts as new labels, retrain the Random Forest "
         "regularly, and keep the Isolation Forest as a safety net for unseen behaviour."),
        ("P3 - Restrict exposure. ", "Do not expose SSH to the internet; place it behind the VPN. Block the "
         "scanned ports at the edge.")]
bullets(recs, "List Number")

# ============================================================================ 9 conclusion
doc.add_heading("IX. Conclusion", 1)
para(f"Looking at firewall, authentication or web logs in isolation gives an incomplete and noisy view of "
     f"an attack. After careful parsing, time normalisation and identifier normalisation, a join on IP, account "
     f"and time window turns three partial views into one incident timeline. Features engineered on this "
     f"joined view raised Random Forest F1 from {res.loc['RF - firewall only'].f1:.2f} (firewall only) and "
     f"{res.loc['RF - web only'].f1:.2f} (web only) to {rf.f1:.2f}. The hybrid detector found all "
     f"{S['incidents_injected']} incidents and ranked the multi-stage attacks at the top. Making correlation "
     f"uncertainty visible, through confidence labels on every inferred link, keeps the analysis honest when "
     f"data is missing. Future work: user-centric and geo-velocity features, streaming detection, and "
     f"validation on real or public multi-source datasets.")

# ============================================================================ references
doc.add_heading("References", 1)
refs = ["K. Kent and M. Souppaya, \"Guide to Computer Security Log Management,\" NIST Special Publication 800-92, 2006.",
        "F. T. Liu, K. M. Ting and Z.-H. Zhou, \"Isolation Forest,\" in Proc. IEEE ICDM, 2008, pp. 413-422.",
        "L. Breiman, \"Random Forests,\" Machine Learning, vol. 45, no. 1, pp. 5-32, 2001.",
        "B. E. Strom et al., \"MITRE ATT&CK: Design and Philosophy,\" The MITRE Corporation, 2018.",
        "F. Valeur, G. Vigna, C. Kruegel and R. A. Kemmerer, \"A Comprehensive Approach to Intrusion Detection "
        "Alert Correlation,\" IEEE Trans. Dependable and Secure Computing, vol. 1, no. 3, pp. 146-169, 2004.",
        "E. M. Hutchins, M. J. Cloppert and R. M. Amin, \"Intelligence-Driven Computer Network Defense Informed by "
        "Analysis of Adversary Campaigns and Intrusion Kill Chains,\" Lockheed Martin, 2011.",
        "F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" JMLR, vol. 12, pp. 2825-2830, 2011.",
        "R. Sommer and V. Paxson, \"Outside the Closed World: On Using Machine Learning for Network Intrusion "
        "Detection,\" in Proc. IEEE Symposium on Security and Privacy, 2010, pp. 305-316.",
        "T. Saito and M. Rehmsmeier, \"The Precision-Recall Plot Is More Informative than the ROC Plot When "
        "Evaluating Binary Classifiers on Imbalanced Datasets,\" PLoS ONE, vol. 10, no. 3, 2015.",
        "OWASP Foundation, \"OWASP Top 10: 2021,\" 2021."]
for i, r in enumerate(refs, 1):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.8)
    p.paragraph_format.first_line_indent = Cm(-0.8)
    run = p.add_run(f"[{i}]  {r}")
    run.font.size = Pt(9.5)

# ============================================================================ appendix
doc.add_heading("Appendix A - Reproducing the results", 1)
para("pip install -r requirements.txt\npython run_all.py\n# open outputs/dashboard.html, or: streamlit run "
     "dashboard_app.py", align=WD_ALIGN_PARAGRAPH.LEFT, size=9.5)
para("Project layout: src/s1_generate_data.py (dataset), s2_clean.py (parsing and normalisation), "
     "s3_features.py (joins and features), s4_detect.py (rules, ML, evaluation, incidents), s5_visualize.py "
     "(figures and dashboard). Outputs are written to data/ and outputs/.", size=10)
doc.add_heading("Appendix B - Feature correlation", 1)
figure("fig10_feature_correlation.png", "Pearson correlation between the engineered features and the label.", 14)
figure("fig2_event_volume.png", "Hourly event volume per source. Red bands mark the injected incidents.")
pt = inc.head(12)[["det_incident", "priority", "priority_score", "ip", "users", "stages", "true_incident"]].copy()
pt["users"] = pt["users"].fillna("-")
pt.columns = ["ID", "Priority", "Score", "IP", "Accounts", "Kill-chain stages", "Answer key"]
table(pt, "Top-12 prioritised incidents produced by the pipeline.", widths=[1.4, 1.5, 1.2, 2.6, 3, 5, 2.2], fs=7.5)

# page numbers in footer
fp = sec.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
    r = fp.add_run()
    if tag:
        e = OxmlElement("w:fldChar")
        e.set(qn("w:fldCharType"), tag)
    else:
        e = OxmlElement("w:instrText")
        e.set(qn("xml:space"), "preserve")
        e.text = text
    r._r.append(e)

doc.core_properties.author = "Mayuresh Khanvilkar"
doc.core_properties.title = "Security Event Correlation Across Three Log Sources"
out = ROOT / "reports" / "Final_Report_Security_Event_Correlation.docx"
doc.save(out)
print("saved", out)
