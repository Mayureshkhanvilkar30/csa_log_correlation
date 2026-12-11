import streamlit as st

from dashboard_lib import SOURCES, card, load

q, link = load("quality"), load("linking")
raw, clean = int(q["raw_lines"].sum()), int(q["clean_rows"].sum())

with st.grid(4, min_column_width=180, gap="small"):
    st.metric("Raw log lines", f"{raw:,}", border=True, height="stretch")
    st.metric("Clean events", f"{clean:,}", border=True, height="stretch")
    st.metric("Duplicates removed", f"{int(q['duplicates_removed'].sum()):,}", border=True, height="stretch")
    st.metric("Malformed lines removed", f"{int(q['malformed'].sum()):,}", border=True, height="stretch")

with card("Cleaning report by log source", "A dash means the check does not apply to that source."):
    issues = {"raw_lines": "Raw lines", "malformed": "Malformed", "duplicates_removed": "Duplicates removed",
              "clean_rows": "Clean events", "missing_ip": "Missing IP", "missing_user": "Missing account",
              "missing_bytes": "Missing bytes", "missing_geo": "Missing location",
              "schema_drift_records": "Schema drift fixed", "username_variants_fixed": "Username variants fixed"}
    t = q.assign(source=q["source"].map(SOURCES)).set_index("source")[list(issues)].rename(columns=issues).T
    st.table(t.map(lambda v: "–" if v != v else f"{int(v):,}"), alt="Cleaning counts for each log source")
    with st.expander("Timestamp formats found"):
        for r in q.itertuples():
            st.markdown(f"**{SOURCES[r.source]}:** {r.timestamp_formats}")

with card("How events were linked to an IP address",
          "Missing IPs are filled by joining the other logs. Ambiguous matches are never guessed."):
    names = {"observed": "Recorded in the log", "inferred_session": "Inferred from login session",
             "inferred_firewall": "Inferred from firewall", "ambiguous": "Ambiguous, left blank",
             "missing": "No match, left blank"}
    t = link.set_index("ip_confidence").reindex(list(names)).fillna(0).astype(int).rename(index=names)
    t = t[["auth", "web"]].rename(columns=SOURCES)
    share = t / t.sum()
    out = t.map("{:,}".format) + " (" + share.map("{:.1%}".format) + ")"
    out.index.name = "IP address"
    st.table(out, alt="Number and share of events by how their IP address was found")
