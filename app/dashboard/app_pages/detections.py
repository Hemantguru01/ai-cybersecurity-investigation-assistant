import pandas as pd
import streamlit as st

from app.core.utils import escape_markdown
from app.dashboard.api_client import ApiError, get

view = st.segmented_control("View", ["Rule alerts", "ML anomalies"], default="Rule alerts",
                            label_visibility="collapsed", key="det_view")

if view == "Rule alerts":
    sev = st.pills("Severity", ["critical", "high", "medium", "low"], selection_mode="multi", key="det_sev")
    try:
        alerts = get("/alerts")
    except ApiError as exc:
        st.error(str(exc))
        st.stop()
    if not alerts:
        st.info("No alerts. Ingest logs first.")
        st.stop()
    df = pd.DataFrame(alerts)
    if sev:
        df = df[df["severity"].isin(sev)]
    df["entities"] = df["entities"].apply(
        lambda e: "; ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in e.items()))
    df["events"] = df["event_ids"].apply(len)
    st.caption(f"{len(df)} alerts. Select a row to see the rule's explanation and evidence.")
    sel = st.dataframe(
        df[["first_seen", "severity", "rule_id", "rule_name", "entities", "events", "alert_id"]],
        hide_index=True, on_select="rerun", selection_mode="single-row", key="alerts_table",
        alt="Rule alerts with severity, rule and involved entities")
    rows = sel.selection.rows
    if rows:
        a = df.iloc[rows[0]]
        with st.container(border=True):
            st.markdown(f"**{a['rule_id']} {a['rule_name']}** — severity **{a['severity']}**")
            st.write(escape_markdown(a["explanation"]))
            st.caption(a["rationale"])
            st.markdown("Observed values")
            st.json(a["observed"], expanded=False)
            st.markdown("Rule configuration")
            st.json(a["rule_config"], expanded=False)
            st.caption(f"{len(a['event_ids'])} supporting events: " + ", ".join(a["event_ids"][:10])
                       + (" …" if len(a["event_ids"]) > 10 else ""))
else:
    only = st.toggle("Anomalous windows only", value=True, key="det_only")
    try:
        items = get("/anomalies", (("anomalous_only", only), ("limit", 2000)))
    except ApiError as exc:
        st.error(str(exc))
        st.stop()
    if not items:
        st.info("No anomaly assessments. A trained model and ingested data are required.")
        st.stop()
    df = pd.DataFrame(items).sort_values(["priority", "anomaly_score"], ascending=False)  # normal before low
    st.caption(f"{len(df)} account-hour windows. Scores are relative Isolation Forest anomaly scores compared to "
               "a validation-tuned threshold; they are not probabilities of attack. "
               "Low priority marks windows that look like a mistyped password from a familiar address.")
    df["top_contributors"] = df["top_features"].apply(
        lambda f: ", ".join(f"{x['feature']} ({x['z_score']:+.1f}σ)" for x in f[:3]))
    st.dataframe(df[["window_start", "entity", "anomaly_score", "threshold", "is_anomalous", "priority", "top_contributors",
                     "priority_reason",                     "assessment_id"]], hide_index=True,
                 column_config={"anomaly_score": st.column_config.NumberColumn(format="%.3f"),
                                "threshold": st.column_config.NumberColumn(format="%.3f")},
                 alt="Anomaly windows ranked by anomaly score with the features that contributed most")
