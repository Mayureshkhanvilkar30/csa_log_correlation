import streamlit as st

from dashboard_lib import C_ATTACK, C_GREY, SOURCE_COLORS, card, hbar, load, rule_name

models, rules, feats = load("models"), load("rules"), load("features")
evaluation, windows, s = load("evaluation"), load("windows"), load("summary")
best = models.loc[models["f1"].idxmax()]

st.caption(f"Scored on {s['windows']:,} windows (one IP, 15 minutes), of which {s['malicious_windows']} are malicious. "
           "Results come from synthetic data, so expect lower scores on real logs.")
with st.grid(4, min_column_width=180, gap="small"):
    st.metric("Best F1 score", f"{best['f1']:.2f}", border=True, height="stretch", help=best["model"])
    st.metric("Precision", f"{best['precision']:.0%}", border=True, height="stretch",
              help="Share of alerted windows that were real attacks, for the best model.")
    st.metric("Recall", f"{best['recall']:.0%}", border=True, height="stretch",
              help="Share of attack windows that were alerted, for the best model.")
    st.metric("False alarms", int(best["fp"]), border=True, height="stretch",
              help="Benign windows alerted by the best model.")

with card("Model comparison", f"Best F1: {best['model']}. Combining the log sources beats any single source."
          if "all 3" in best["model"] else f"Best F1: {best['model']}."):
    ranked = models.sort_values("f1", ascending=False)
    bar = {"min_value": 0, "max_value": 1, "format": "%.2f", "width": 120}
    st.dataframe(ranked[["model", "f1", "precision", "recall", "pr_auc", "tp", "fp", "fn"]], hide_index=True,
                 alt="Detection models ranked by F1 score", column_config={
                     "model": st.column_config.TextColumn("Model", width="medium"),
                     "f1": st.column_config.ProgressColumn("F1", **bar),
                     "precision": st.column_config.ProgressColumn("Precision", **bar),
                     "recall": st.column_config.ProgressColumn("Recall", **bar),
                     "pr_auc": st.column_config.NumberColumn("PR AUC", format="%.2f"),
                     "tp": "Caught", "fp": "False alarms", "fn": "Missed"})

left, right = st.columns(2)
with left, card("Correlation rule hits", "Windows where each rule fired, split by the answer key."):
    hits = rules.assign(Rule=rules["rule"].map(rule_name)).rename(
        columns={"on_malicious": "Attack", "on_benign": "Benign"})[["Rule", "Attack", "Benign"]]
    st.echarts_chart({
        "legend": {"top": 0, "left": 0}, "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
        "grid": {"left": 8, "right": 20, "top": 34, "bottom": 4, "containLabel": True},
        "dataset": {"source": hits}, "xAxis": {"type": "value"},
        "yAxis": {"type": "category", "inverse": True, "axisTick": {"show": False}},
        "series": [{"type": "bar", "name": n, "stack": "hits", "barMaxWidth": 18, "itemStyle": {"color": c},
                    "encode": {"x": n, "y": "Rule"}} for n, c in (("Attack", C_ATTACK), ("Benign", C_GREY))],
    }, height=370, key="rule_hits", alt="Rule hits on attack and benign windows; slow brute force fires most")
with right, card("Most important features", "Top 10 by Random Forest importance, all sources combined."):
    top = feats.set_axis(["Feature", "Importance"], axis=1).head(10)
    top["Importance"] *= 100
    hbar(top, "Feature", "Importance", fmt="%.1f%%", key="features",
         alt="Feature importance, led by failed logins in the last hour")

left, right = st.columns(2)
with left, card("Time to detect each attack", "Minutes from attack start to first alert."):
    ttd = evaluation.sort_values("minutes_to_detect").rename(
        columns={"incident_id": "Attack", "minutes_to_detect": "Minutes"}).dropna(subset=["Minutes"])
    hbar(ttd, "Attack", "Minutes", fmt="%d min", alt="Minutes to detect each injected attack", key="ttd")
with right, card("Effect of the correlation window", "F1 score for each window size."):
    w = windows.rename(columns={"window": "Window", "rules_f1": "Correlation rules", "rf_f1": "Random Forest"})
    st.echarts_chart({
        "legend": {"top": 0, "left": 0}, "tooltip": {"trigger": "axis", "valueFormatter": "%.2f"},
        "grid": {"left": 8, "right": 20, "top": 40, "bottom": 4, "containLabel": True},
        "dataset": {"source": w[["Window", "Correlation rules", "Random Forest"]]},
        "xAxis": {"type": "category"}, "yAxis": {"type": "value", "min": 0, "max": 1},
        "series": [{"type": "line", "name": n, "symbolSize": 8, "lineStyle": {"width": 2}, "itemStyle": {"color": c},
                    "encode": {"x": "Window", "y": n}}
                   for n, c in (("Correlation rules", SOURCE_COLORS["auth"]),
                                ("Random Forest", SOURCE_COLORS["firewall"]))],
    }, height=376, key="window_size", alt="F1 by window size; Random Forest stays above the rules at every size")
