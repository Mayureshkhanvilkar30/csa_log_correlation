"""Shared data loading, labels and chart helpers for the Streamlit dashboard."""
import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from config import C_ATTACK, C_GREY, SOURCE_COLORS  # noqa: E402

OUT = ROOT / "outputs"
SOURCES = {"firewall": "Firewall", "auth": "Authentication", "web": "Web"}
PRIORITIES = ["High", "Medium", "Low"]
PRIORITY_COLORS = ["red", "orange", "gray"]
STAGES = ["Reconnaissance", "Credential access", "Initial access", "Exploitation", "Exfiltration"]

FILES = {
    "events": ROOT / "data" / "processed" / "events_unified.csv",
    "incidents": OUT / "incidents_detected.csv",
    "timeline": OUT / "incident_timeline.csv",
    "evaluation": OUT / "incident_evaluation.csv",
    "models": OUT / "model_metrics.csv",
    "features": OUT / "feature_importance.csv",
    "quality": OUT / "data_quality_report.csv",
    "linking": OUT / "identifier_linking.csv",
    "rules": OUT / "rule_hits.csv",
    "windows": OUT / "window_sensitivity.csv",
    "summary": OUT / "summary.json",
}
DATES = {"events": ["ts"], "timeline": ["ts"], "incidents": ["first_alert", "last_alert"]}


def missing_files():
    return [p.relative_to(ROOT).as_posix() for p in FILES.values() if not p.exists()]


@st.cache_data(max_entries=30)
def _read(name, modified):  # `modified` refreshes the cache after run_all.py is run again
    if name == "summary":
        return json.loads(FILES[name].read_text())
    df = pd.read_csv(FILES[name], parse_dates=DATES.get(name))
    if name == "incidents":
        for col in ("users", "stages", "rules_fired"):
            df[col] = df[col].fillna("").map(lambda s: [x.strip() for x in s.split(";") if x.strip()])
    return df


def load(name):
    return _read(name, FILES[name].stat().st_mtime_ns)


def rule_name(rule):
    """R4_slow_brute_force -> R4 Slow brute force"""
    code, _, rest = rule.partition("_")
    rest = rest.replace("cred_", "credential_").replace("dir_bruteforce", "directory_brute_force")
    return f"{code} {rest.replace('_', ' ').capitalize()}"


def rule_meaning(text):
    text = text.replace(">=", "at least ")
    return text[0].upper() + text[1:]


def queue_table(df):
    """Incident columns ready for display."""
    return pd.DataFrame({
        "Incident": df["det_incident"],
        "Priority": df["priority"].map(lambda p: [p]),
        "Score": df["priority_score"],
        "Source IP": df["ip"],
        "Accounts": df["users"].map(", ".join),
        "First alert": df["first_alert"],
        "Stages": df["stages"].map(", ".join),
        "Log sources": df["sources"],
        "Events": df["n_events"],
    })


def queue_config():
    return {
        "Incident": st.column_config.TextColumn(width="small", pinned=True),
        "Priority": st.column_config.MultiselectColumn(options=PRIORITIES, color=PRIORITY_COLORS, width="small"),
        "Score": st.column_config.NumberColumn(format="%.1f", width="small"),
        "First alert": st.column_config.DatetimeColumn("First alert (UTC)", format="D MMM, HH:mm", timezone="UTC"),
        "Stages": st.column_config.TextColumn(width="large"),
        "Log sources": st.column_config.NumberColumn(format="%d of 3", width="small"),
        "Events": st.column_config.NumberColumn(width="small"),
    }


def card(title, caption=None):
    box = st.container(border=True)
    box.markdown(f"**{title}**")
    if caption:
        box.caption(caption)
    return box


def hbar(df, label, value, *, fmt="plain", alt, maximum=None, color=SOURCE_COLORS["firewall"], key=None):
    """Single-series horizontal bars, first row on top, value printed at the bar end."""
    x_axis = {"type": "value", "show": False}
    if maximum:
        x_axis["max"] = maximum
    st.echarts_chart({
        "grid": {"left": 8, "right": 56, "top": 4, "bottom": 4, "containLabel": True},
        "tooltip": {"valueFormatter": fmt},
        "dataset": {"source": df[[label, value]]},
        "xAxis": x_axis,
        "yAxis": {"type": "category", "inverse": True, "axisTick": {"show": False}, "axisLine": {"show": False}},
        "series": [{"type": "bar", "barMaxWidth": 18, "itemStyle": {"color": color},
                    "encode": {"x": value, "y": label},
                    "label": {"show": True, "position": "right", "formatter": fmt}}],
    }, height=24 + 32 * len(df), alt=alt, key=key)
