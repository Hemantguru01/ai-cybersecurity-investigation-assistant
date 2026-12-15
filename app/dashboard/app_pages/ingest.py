import pandas as pd
import streamlit as st

from app.dashboard.api_client import ApiError, get, post

st.caption("Accepted formats: CSV, JSON (array or object with an events list) and JSONL. Files are validated, "
           "normalised and de-duplicated. Log content is treated as untrusted data.")

with st.form("upload"):
    file = st.file_uploader("Log file", type=["csv", "json", "jsonl", "ndjson"])
    process = st.toggle("Run detection, ML scoring and correlation after upload", value=True)
    submitted = st.form_submit_button("Upload and process", icon=":material/upload:", type="primary")

if submitted:
    if file is None:
        st.warning("Choose a file first.")
    else:
        with st.spinner("Ingesting and processing…"):
            try:
                res = post("/ingest", params={"process": process},
                           files={"file": (file.name, file.getvalue())})
            except ApiError as exc:
                st.error(str(exc), title="Upload rejected")
                res = None
        if res:
            s = res["summary"]
            st.success(f"{s['accepted']:,} events accepted from {s['total_records']:,} records "
                       f"({s['log_type_detected']}).", title="Upload processed")
            with st.container(horizontal=True):
                st.metric("Records", s["total_records"], border=True)
                st.metric("Accepted", s["accepted"], border=True)
                st.metric("Rejected", s["rejected"], border=True)
                st.metric("Duplicates (file)", s["duplicates_in_file"], border=True)
                st.metric("Duplicates (stored)", s["duplicates_existing"], border=True)
            if s["quality_flag_counts"]:
                st.caption("Quality flags: " + ", ".join(f"{k} ({v})" for k, v in s["quality_flag_counts"].items()))
            if s["errors"]:
                st.dataframe(pd.DataFrame(s["errors"]), hide_index=True,
                             alt="Rejected records with their record number and rejection reason")
                if s["errors_truncated"]:
                    st.caption("Only the first errors are listed.")
            if res.get("pipeline"):
                p = res["pipeline"]
                st.info(f"{p['alerts']} alerts, {p['anomalous_windows']} anomalous windows "
                        f"({p.get('low_priority_windows', 0)} low priority), {p['incidents']} "
                        f"incidents after processing ({p['timings']['total_s']:.2f} s).", title="Pipeline")

st.subheader("Ingestion history")
try:
    hist = get("/ingestions")
except ApiError as exc:
    st.error(str(exc))
    st.stop()
if hist:
    df = pd.DataFrame(hist)[["ingested_at", "source_file", "file_format", "log_type_detected", "total_records",
                             "accepted", "rejected", "duplicates_in_file", "duplicates_existing", "batch_id"]]
    st.dataframe(df, hide_index=True, alt="Previous uploads with accepted and rejected record counts")
else:
    st.caption("No uploads yet.")
