import pandas as pd
import streamlit as st

from app.dashboard.api_client import ApiError, get

try:
    invs = get("/investigations")
    reps = get("/reports")
except ApiError as exc:
    st.error(str(exc), title="Backend unavailable")
    st.stop()

st.subheader("Investigations")
if invs:
    st.dataframe(pd.DataFrame(invs)[["created_at", "incident_id", "provider", "model", "is_llm_generated",
                                     "validation_valid", "issues", "fallback_reason", "investigation_id"]],
                 hide_index=True, alt="All investigations with provider and validation outcome")
else:
    st.caption("No investigations yet.")

st.subheader("Reports")
if reps:
    st.dataframe(pd.DataFrame(reps), hide_index=True, alt="All generated incident reports")
    st.caption("Open an incident on the **Incidents** page to download its report.")
else:
    st.caption("No reports yet.")
