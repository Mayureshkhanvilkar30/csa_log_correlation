import pandas as pd
import streamlit as st

from dashboard_lib import (C_ATTACK, PRIORITIES, SOURCE_COLORS, SOURCES, STAGES, card, hbar, load, queue_config,
                           queue_table)

inc, ev, s = load("incidents"), load("events"), load("summary")
high = inc[inc["priority"] == "High"]

st.caption(f"{ev['ts'].min():%d %b %H:%M} to {ev['ts'].max():%d %b %Y %H:%M} (UTC)")

with st.grid(5, min_column_width=170, gap="small"):
    st.metric("High-priority incidents", f"{len(high)} of {len(inc)}", border=True, height="stretch")
    st.metric("Attacks detected", f"{s['incidents_detected']} of {s['incidents_injected']}", border=True,
              height="stretch", help="Injected attacks that raised at least one alert.")
    st.metric("Median time to detect", f"{s['median_minutes_to_detect']:.0f} min", border=True, height="stretch",
              help="From the start of the attack to the end of the first alerted 15-minute window.")
    st.metric("False positives", f"{s['false_positive_groups']} of {len(inc)}", border=True, height="stretch",
              help="Incident groups that match no injected attack.")
    st.metric("Events analysed", f"{len(ev):,}", border=True, height="stretch", help="After cleaning.")

with card("Event volume by log source", "Shaded bands are high-priority incidents. Each source has its own scale."):
    bucket = st.segmented_control("Time bucket", ["15 min", "1 hour"], default="15 min", required=True, key="bucket")
    vol = (ev.groupby([pd.Grouper(key="ts", freq={"15 min": "15min", "1 hour": "1h"}[bucket]), "source"])
           .size().unstack(fill_value=0).reindex(columns=list(SOURCES), fill_value=0)
           .rename(columns=SOURCES).reset_index().rename(columns={"ts": "Time"}))
    bands = [[{"xAxis": r.first_alert}, {"xAxis": r.last_alert}] for r in high.itertuples()]
    n = len(SOURCES)
    st.echarts_chart({
        "useUTC": True,
        "tooltip": {"trigger": "axis"},
        "axisPointer": {"link": [{"xAxisIndex": "all"}]},
        "title": [{"text": name, "left": 8, "top": 4 + i * 130, "textStyle": {"fontSize": 13}}
                  for i, name in enumerate(SOURCES.values())],
        "grid": [{"left": 48, "right": 16, "top": 30 + i * 130, "height": 84} for i in range(n)],
        "dataset": {"source": vol},
        "xAxis": [{"type": "time", "gridIndex": i, "axisLabel": {"show": i == n - 1, "hideOverlap": True}}
                  for i in range(n)],
        "yAxis": [{"type": "value", "gridIndex": i, "splitNumber": 2} for i in range(n)],
        "dataZoom": [{"type": "slider", "xAxisIndex": list(range(n)), "bottom": 6, "height": 22}],
        "series": [{"type": "line", "name": name, "xAxisIndex": i, "yAxisIndex": i, "showSymbol": False,
                    "lineStyle": {"width": 2}, "itemStyle": {"color": SOURCE_COLORS[src]},
                    "encode": {"x": "Time", "y": name},
                    "markArea": {"silent": True, "itemStyle": {"color": C_ATTACK, "opacity": 0.18}, "data": bands}}
                   for i, (src, name) in enumerate(SOURCES.items())],
    }, height=460, key="volume", alt="Events over time per log source, with spikes during high-priority incidents")

left, right = st.columns([2, 1])
with left, card("Highest-priority incidents", "Open an incident to see its full timeline."):
    top = high.head(8).reset_index(drop=True)
    table = queue_table(top)[["Incident", "Priority", "Score", "Source IP", "First alert", "Log sources"]]
    table["Action"] = ":material/open_in_new: Open"
    st.dataframe(table, hide_index=True, alt="High-priority incidents, highest score first",
                 column_config={**queue_config(),
                                "Action": st.column_config.ButtonColumn("", key="open_incident", type="tertiary")})
    click = st.session_state.get("open_incident")
    if click is not None:
        st.session_state["incident"] = top.loc[click.row, "det_incident"]
        st.switch_page("app_pages/incidents.py")
with right:
    with card("Incidents by priority"):
        counts = inc["priority"].value_counts().reindex(PRIORITIES, fill_value=0)
        hbar(counts.rename_axis("Priority").reset_index(name="Incidents"), "Priority", "Incidents",
             alt="Number of incidents at each priority", key="by_priority")
    with card("Incidents by attack stage", "One incident can span several stages."):
        counts = inc["stages"].explode().value_counts().reindex(STAGES, fill_value=0)
        hbar(counts.rename_axis("Stage").reset_index(name="Incidents"), "Stage", "Incidents",
             alt="Number of incidents that reached each attack stage", key="by_stage")
