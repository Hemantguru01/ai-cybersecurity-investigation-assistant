"""SOC dashboard entry point.

Run (with the API already running):
    streamlit run app/dashboard/streamlit_app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:  # allow `from app.dashboard...` imports in pages
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

PAGES = Path(__file__).parent / "app_pages"

page = st.navigation(
    [
        st.Page(PAGES / "overview.py", title="Overview", icon=":material/dashboard:", default=True,
                help="System status, incident severity distribution, alerts by rule and the last pipeline run."),
        st.Page(PAGES / "ingest.py", title="Ingest logs", icon=":material/upload_file:",
                help="Upload CSV/JSON/JSONL logs, see validation results and the ingestion history."),
        st.Page(PAGES / "detections.py", title="Alerts and anomalies", icon=":material/notifications:",
                help="Rule-based alerts with explanations and ML anomaly assessments with feature contributions."),
        st.Page(PAGES / "incidents.py", title="Incidents", icon=":material/policy:",
                help="Correlated incidents: timeline, evidence, investigation, report download and analyst review."),
        st.Page(PAGES / "knowledge.py", title="Knowledge search", icon=":material/menu_book:",
                help="Semantic search over MITRE ATT&CK, NIST guidance and curated playbooks with citations."),
        st.Page(PAGES / "history.py", title="History", icon=":material/history:",
                help="All past investigations and generated reports."),
    ],
    position="top",
)

with st.sidebar:
    from app.dashboard.api_client import base_url

    st.caption(f"Backend: `{base_url()}`")
    st.caption("Findings are signals for human review, not confirmed attacks. "
               "No automated response actions are taken.")
    if st.button("Refresh data", icon=":material/refresh:"):
        st.cache_data.clear()
        st.rerun()

st.title(page.title, icon=page.icon)
page.run()
