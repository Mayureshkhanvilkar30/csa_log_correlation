# Security Event Correlation Across Three Log Sources (Case Study 17)

A company stores its **firewall**, **authentication** and **web application** logs separately. Each log shows only part of an attack. This project joins the three logs by **IP, account and time window**, rebuilds each incident as one timeline, and detects attacks with **correlation rules + machine learning**.

## Quick start

```bash
pip install -r requirements.txt
python run_all.py                 # about 1 minute; regenerates everything
# then open outputs/dashboard.html in a browser
python -m streamlit run dashboard_app.py    # optional live dashboard
python reports/make_report.py     # rebuild the paper (DOCX)
python reports/make_slides.py     # rebuild the slides (PPTX)
```

## What each step does

| Step | Script | What it does | Main output |
|---|---|---|---|
| 1 Noisy dataset | `src/s1_generate_data.py` | Simulates 3 days, 55 employees, 11 injected attacks (5 scenarios) and 9 kinds of noise | `data/raw/*.log`, `data/ground_truth/incidents.csv` |
| 2 Cleaning | `src/s2_clean.py` | Regex/JSON parsing, all times to UTC, usernames and IPs normalised, duplicates and malformed lines removed | `data/processed/*_clean.csv`, `events_unified.csv`, `outputs/data_quality_report.csv` |
| 3 Correlation + features | `src/s3_features.py` | Fills missing IPs by joining sources (with a confidence label), then builds 26 features per (IP, 15-min window) | `data/processed/features.csv`, `outputs/identifier_linking.csv` |
| 4 Detection | `src/s4_detect.py` | 9 correlation rules, Isolation Forest, Random Forest (single-source vs all-source), hybrid; IP-grouped cross-validation; incident grouping, priority, timelines | `outputs/model_metrics.csv`, `incidents_detected.csv`, `incident_timeline.csv`, `incident_evaluation.csv` |
| 5 Visualisation | `src/s5_visualize.py` | 11 figures + a self-contained interactive dashboard | `outputs/figures/*.png`, `outputs/dashboard.html` |

## Attack scenarios injected

| | Scenario | Seen in |
|---|---|---|
| A | Brute force, then login, then SQL injection, then exfiltration | firewall + auth + web |
| B | Port scan, then web exploitation (directory brute force, SQLi, XSS, traversal) | firewall + web |
| C | Credential stuffing (one IP, many accounts), then use of a stolen account | auth + web |
| D | Account takeover: one clean foreign login at night, then bulk export | auth + web + firewall |
| E | Low-and-slow brute force (1 to 3 failures every 15 min for 6 h) | auth + firewall |

**Noise:** IST, UTC and -0500 time zones; syslog lines without a year; epoch and ISO timestamps; `jdoe` / `CORP\jdoe` / `jdoe@corp.example`; schema drift; missing IP, geo and bytes; duplicates; truncated lines; `::ffff:` IPs; URL-encoded payloads; a 75 s clock skew on web02; and benign look-alikes (forgotten passwords, scanners, a crawler, a health monitor).

## Key results (seed 42)

| Model | Precision | Recall | F1 |
|---|---|---|---|
| Correlation rules | 0.86 | 0.78 | 0.82 |
| Isolation Forest (no labels) | 0.41 | 0.48 | 0.44 |
| Random Forest, firewall only | 0.04 | 0.67 | 0.07 |
| Random Forest, auth only | 0.93 | 0.88 | 0.90 |
| Random Forest, web only | 0.10 | 0.95 | 0.18 |
| **Random Forest, all 3 sources** | **0.94** | **0.95** | **0.95** |
| Hybrid (rules OR RF) | 0.84 | 0.98 | 0.91 |

The hybrid detector found **all 11 incidents**, with a median time to detect of 15 minutes. It produced 21 incident groups, 10 of which were false positives, mostly ranked Medium or Low.

## Viva cheat-sheet

- **Why synthetic data?** Real labelled multi-source logs are not public. Generating the data means we know exactly which events are attacks, so the evaluation is honest. The limitation is that the results are optimistic.
- **Why a 15-minute window?** It balances detection speed against noise. `outputs/window_sensitivity.csv` compares 5, 15, 30 and 60 minutes.
- **Why GroupKFold by IP?** If windows from the same attacker IP were in both the training and test folds, the model would memorise the IP's behaviour and look better than it is. That is leakage.
- **Why precision/recall rather than accuracy?** Only 2.4% of windows are attacks. A model that always says "benign" gets 97.6% accuracy and is useless.
- **What is correlation uncertainty here?** Every event carries a `link` / `ip_confidence` label: observed, inferred from session, inferred from firewall, ambiguous, or missing. Ambiguous links are never guessed.
- **Why did Isolation Forest have low precision?** It finds rare behaviour, and rare does not mean malicious. The crawler and the monitor are rare but harmless.

## Folder layout

```
run_all.py, requirements.txt
dashboard_app.py, dashboard_lib.py, app_pages/, .streamlit/   live dashboard (entry point, helpers, pages, theme)
src/            pipeline scripts (config.py holds paths, window size, colours)
data/raw/       generated noisy logs        data/processed/  cleaned + feature tables
data/ground_truth/incidents.csv            answer key (evaluation only)
outputs/        metrics, incidents, timelines, dashboard.html, figures/
reports/        Final report (DOCX + PDF), presentation (PPTX) and the scripts that build them
```
