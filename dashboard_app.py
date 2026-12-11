"""
Live dashboard.   Run:  python -m streamlit run dashboard_app.py
(Run `python run_all.py` first so the outputs/ folder exists.)
"""
import streamlit as st

from dashboard_lib import missing_files

st.set_page_config(page_icon=":material/shield:", layout="wide")

missing = missing_files()
if missing:
    st.error("Run `python run_all.py` to create them, then reload this page.\n\n"
             + "\n".join(f"- `{m}`" for m in missing), title="Pipeline output is missing")
    st.stop()

page = st.navigation([
    st.Page("app_pages/overview.py", title="Overview", icon=":material/monitoring:", default=True,
            help="Headline results, event volume and the highest-priority incidents."),
    st.Page("app_pages/incidents.py", title="Incidents", icon=":material/crisis_alert:",
            help="Filter the incident queue and inspect the correlated timeline of one incident."),
    st.Page("app_pages/detection.py", title="Detection performance", icon=":material/model_training:",
            help="How the rules and models score against the known injected attacks."),
    st.Page("app_pages/data_quality.py", title="Data quality", icon=":material/fact_check:",
            help="What cleaning removed and how reliably events were linked to an IP."),
])
with st.sidebar:
    st.markdown("**Security event correlation**")
    st.caption("Firewall, authentication and web logs joined by IP, account and 15-minute window. "
               "Synthetic data; all times are UTC.")

st.title(page.title, anchor=False)
page.run()
