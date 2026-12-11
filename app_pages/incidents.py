import streamlit as st

from dashboard_lib import (PRIORITIES, PRIORITY_COLORS, SOURCE_COLORS, SOURCES, STAGES, load, queue_config,
                           queue_table, rule_meaning, rule_name)

inc, rules = load("incidents"), load("rules").set_index("rule")

with st.container(horizontal=True, vertical_alignment="bottom"):
    priority = st.pills("Priority", PRIORITIES, selection_mode="multi", key="f_priority")
    stage = st.pills("Attack stage", STAGES, selection_mode="multi", key="f_stage")
search = st.text_input("Search IP or account", key="f_search", placeholder="e.g. 24.52 or john.patel").strip().lower()

view = inc
if priority:
    view = view[view["priority"].isin(priority)]
if stage:
    view = view[view["stages"].map(lambda x: bool(set(x) & set(stage)))]
if search:
    view = view[[search in f"{ip} {' '.join(u)}".lower() for ip, u in zip(view["ip"], view["users"])]]
view = view.reset_index(drop=True)
if view.empty:
    st.info("No incidents match these filters.", icon=":material/filter_alt_off:")
    st.stop()

ids = view["det_incident"].tolist()
if st.session_state.get("incident") not in ids:
    st.session_state["incident"] = ids[0]

table_key = "queue_" + "_".join(ids)  # a new filter result starts with no row selected


def pick_row():
    rows = st.session_state[table_key].selection.rows
    if rows:
        st.session_state["incident"] = ids[rows[0]]


with st.container(border=True):
    st.markdown(f"**Incident queue** ({len(view)} of {len(inc)})")
    st.caption("Highest score first. Select a row to inspect it below.")
    st.dataframe(queue_table(view), hide_index=True, column_config=queue_config(), key=table_key,
                 height=min(320, 38 + 35 * len(view)), on_select=pick_row, selection_mode="single-row",
                 alt="Detected incidents ranked by priority score")

picked = st.selectbox("Incident", ids, key="incident", width=240)
row = view.set_index("det_incident").loc[picked]
color = dict(zip(PRIORITIES, PRIORITY_COLORS))[row["priority"]]
st.header(f"{picked}: {row['ip']} :{color}-badge[{row['priority']} priority]", anchor=False)

with st.grid(5, min_column_width=160, gap="small"):
    st.metric("Priority score", f"{row['priority_score']:.1f}", border=True, height="stretch",
              help="Rule score + 3 x log sources + 2 x attack stages + 5 x model probability.")
    st.metric("Rule score", int(row["max_rule_score"]), border=True, height="stretch",
              help="Highest score in one window. 3 or more raises an alert.")
    st.metric("Model probability", f"{row['max_rf_proba']:.0%}", border=True, height="stretch",
              help="Highest Random Forest probability in one window.")
    st.metric("Correlated events", f"{row['n_events']:,}", border=True, height="stretch")
    st.metric("Linked by direct IP", f"{row['pct_direct_ip_links']:.0f}%", border=True, height="stretch",
              help="The rest were linked by an inferred IP or by account only.")

tl = load("timeline").query("det_incident == @picked").copy()
tl["Stage"] = tl["stage"].str[2:]
order = [x for x in ["Network activity", "Web activity", *STAGES] if x in set(tl["Stage"])]

left, right = st.columns([2, 1])
with left, st.container(border=True, height="stretch"):
    st.markdown("**Attack timeline**")
    shown = st.pills("Log sources", list(SOURCES), default=list(SOURCES), format_func=SOURCES.get,
                     selection_mode="multi", key="f_source")
    tl = tl[tl["source"].isin(shown)]
    if tl.empty:
        st.info("No events from the selected log sources.")
    else:
        plot = tl.rename(columns={"ts": "Time", "event": "Event", "detail": "Detail", "user": "Account"})
        plot = plot[["Time", "Stage", "source", "Event", "Detail", "Account"]].fillna({"Account": "-", "Detail": "-"})
        present = [x for x in SOURCES if x in set(plot["source"])]
        st.echarts_chart({
            "useUTC": True,
            "legend": {"top": 0, "left": 0},
            "tooltip": {"trigger": "item"},
            "grid": {"left": 8, "right": 20, "top": 36, "bottom": 52, "containLabel": True},
            "dataset": [{"source": plot}] + [
                {"transform": {"type": "filter", "config": {"dimension": "source", "=": x}}} for x in present],
            "xAxis": {"type": "time", "axisLabel": {"hideOverlap": True}},
            "yAxis": {"type": "category", "data": order, "splitLine": {"show": True}},
            "dataZoom": [{"type": "slider", "bottom": 6, "height": 22}],
            "series": [{"type": "scatter", "name": SOURCES[x], "datasetIndex": i, "symbolSize": 10,
                        "itemStyle": {"color": SOURCE_COLORS[x], "opacity": 0.75},
                        "encode": {"x": "Time", "y": "Stage", "tooltip": ["Time", "Event", "Detail", "Account"]}}
                       for i, x in enumerate(present, 1)],
        }, height=380, key="timeline", alt=f"Events of {picked} over time, grouped by attack stage")
with right, st.container(border=True, height="stretch"):
    st.markdown("**Why it was flagged**")
    if row["rules_fired"]:
        for r in row["rules_fired"]:
            st.markdown(f"**{rule_name(r)}**  \n{rule_meaning(rules.loc[r, 'meaning'])}")
    else:
        st.markdown("No correlation rule fired. The Random Forest model raised this alert on its own.")
    st.markdown("**Accounts with a successful login**")
    st.markdown(", ".join(f"`{u}`" for u in row["users"]) or "None")
    with st.expander("Answer key", icon=":material/key:"):
        if row["true_incident"] == "FALSE POSITIVE":
            st.markdown("False positive: no injected attack matches this incident.")
        else:
            truth = load("evaluation").set_index("incident_id").loc[row["true_incident"]]
            st.markdown(f"**{row['true_incident']}**, scenario {truth['scenario'].replace('->', 'then')}. "
                        f"Detected after {truth['minutes_to_detect']:.0f} minutes.")

with st.container(border=True):
    events = tl[["ts", "source", "Stage", "event", "detail", "user", "status", "link"]]
    with st.container(horizontal=True, vertical_alignment="center", horizontal_alignment="distribute"):
        st.markdown(f"**Event log** ({len(events):,} events)")
        st.download_button("Download CSV", events.to_csv(index=False).encode(), f"{picked}_events.csv", "text/csv",
                           icon=":material/download:", on_click="ignore")
    st.dataframe(events.assign(user=events["user"].fillna("–")), hide_index=True, height=360, alt=f"All correlated events for {picked}", column_config={
        "ts": st.column_config.DatetimeColumn("Time (UTC)", format="D MMM, HH:mm:ss", timezone="UTC"),
        "source": "Source", "event": "Event", "detail": st.column_config.TextColumn("Detail", width="medium"),
        "user": "Account", "status": "Status", "link": "Linked by"})
