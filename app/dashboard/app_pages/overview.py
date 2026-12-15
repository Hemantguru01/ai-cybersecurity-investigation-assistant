import pandas as pd
import streamlit as st

from app.dashboard.api_client import ApiError, get

SEV_ORDER = ["critical", "high", "medium", "low"]

try:
    status = get("/status")
    incidents = get("/incidents")
    alerts = get("/alerts")
except ApiError as exc:
    st.error(str(exc), title="Backend unavailable")
    st.stop()

c = status["counts"]
with st.container(horizontal=True):
    st.metric("Events", f"{c['events']:,}", border=True)
    st.metric("Alerts", f"{c['alerts']:,}", border=True)
    st.metric("Anomaly windows scored", f"{c['anomaly_assessments']:,}", border=True)
    st.metric("Open incidents", sum(i["status"] in ("open", "investigating") for i in incidents), border=True)
    st.metric("Investigations", c["investigations"], border=True)

if not c["events"]:
    st.info("No events yet. Upload logs on the **Ingest logs** page, for example the synthetic samples in "
            "`data/samples/`.", title="Nothing ingested")

left, right = st.columns(2)
with left, st.container(border=True):
    st.subheader("Incidents by severity")
    if incidents:
        df = (pd.DataFrame(incidents)["severity"].value_counts().reindex(SEV_ORDER, fill_value=0)
              .rename_axis("severity").reset_index(name="incidents"))
        st.echarts_chart({
            "dataset": {"source": df},
            "xAxis": {"type": "category"}, "yAxis": {"type": "value", "minInterval": 1},
            "tooltip": {"trigger": "axis"},
            "series": [{"type": "bar", "encode": {"x": "severity", "y": "incidents"}, "label": {"show": True,
                                                                                            "position": "top"}}],
        }, height=280, alt="Number of correlated incidents per severity level")
    else:
        st.caption("No incidents.")
with right, st.container(border=True):
    st.subheader("Alerts by rule")
    if alerts:
        df = pd.DataFrame(alerts).groupby(["rule_id", "rule_name"]).size().reset_index(name="alerts")
        df["rule"] = df["rule_id"] + " " + df["rule_name"]
        st.echarts_chart({
            "dataset": {"source": df[["rule", "alerts"]].sort_values("alerts")},
            "yAxis": {"type": "category", "axisLabel": {"width": 110, "overflow": "truncate"}},
            "xAxis": {"type": "value", "minInterval": 1}, "grid": {"left": 8, "right": 24, "containLabel": True},
            "tooltip": {"trigger": "axis"},
            "series": [{"type": "bar", "encode": {"y": "rule", "x": "alerts"}, "label": {"show": True,
                                                                                    "position": "right"}}],
        }, height=280, alt="Number of alerts raised by each detection rule")
    else:
        st.caption("No alerts.")

with st.container(border=True):
    st.subheader("Components")
    a, b, d = st.columns(3)
    with a:
        st.markdown("**ML anomaly model**")
        m = status["ml_model"]
        if m:
            st.markdown(f"`{m['model_name']}` version `{m['model_version']}`  \nthreshold {m['threshold']:.3f}, "
                        f"trained {m['trained_at'][:19]}")
            if m.get("synthetic_training_data"):
                st.caption("Trained on SYNTHETIC data; scores are relative anomaly scores, not probabilities.")
        else:
            st.warning("No trained model. Run `python -m evaluation.scripts.evaluate_ml`.", title="ML disabled")
    with b:
        st.markdown("**Knowledge index**")
        k = status["knowledge_index"]
        if k:
            st.markdown(f"{k['chunks']:,} chunks from {k['documents']:,} documents  \nembedder `{k['embedder']}`")
        else:
            st.warning(status["knowledge_index_error"] or "Unavailable", title="Knowledge search disabled")
    with d:
        st.markdown("**Investigation provider**")
        st.markdown(f"`{status['llm_provider']}`" + (f" / `{status['llm_model']}`" if status["llm_model"] else ""))
        if status["llm_provider"].startswith("offline"):
            st.caption("Deterministic offline analysis (no LLM). Set CIA_LLM_PROVIDER=anthropic to use Claude.")

run = status["last_pipeline_run"]
if run:
    with st.container(border=True):
        st.subheader("Last pipeline run")
        t = run.get("timings", {})
        with st.container(horizontal=True):
            st.metric("Completed", run["completed_at"][:19].replace("T", " "))
            st.metric("ML status", run["ml_status"])
            st.metric("Anomalous windows", run["anomalous_windows"])
            st.metric("Of these, low priority", run.get("low_priority_windows", 0))
            st.metric("Total time", f"{t.get('total_s', 0):.2f} s")
st.caption(status["security_boundary"])
