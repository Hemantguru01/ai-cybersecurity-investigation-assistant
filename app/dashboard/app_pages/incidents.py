import functools

import pandas as pd
import streamlit as st

from app.core.utils import escape_markdown
from app.dashboard.api_client import ApiError, get, get_text, post

SEV_ICON = {"critical": ":red[● critical]", "high": ":orange[● high]", "medium": ":blue[● medium]",
            "low": ":gray[● low]"}
STATUSES = ["open", "investigating", "closed"]
REVIEW_STATES = ["pending_review", "reviewed_true_positive", "reviewed_false_positive", "reviewed_benign",
                 "needs_more_information"]

show_superseded = st.toggle("Include superseded incidents", key="inc_superseded")
try:
    incidents = get("/incidents", (("include_superseded", show_superseded),))
except ApiError as exc:
    st.error(str(exc), title="Backend unavailable")
    st.stop()
if not incidents:
    st.info("No incidents yet. Ingest logs on the **Ingest logs** page.")
    st.stop()

df = pd.DataFrame(incidents)
df["_rank"] = df["severity"].map({"critical": 0, "high": 1, "medium": 2, "low": 3})
df = df.sort_values(["_rank", "last_seen"], ascending=[True, False]).reset_index(drop=True)
df["users"] = df["entities"].apply(lambda e: ", ".join(e.get("users", [])[:4]))
df["source IPs"] = df["entities"].apply(lambda e: ", ".join(e.get("src_ips", [])[:4]))
df["rules"] = df["rule_ids"].apply(", ".join)
st.caption("Select an incident. Severity reflects correlated signals and is not a confirmation of an attack.")
sel = st.dataframe(
    df[["severity", "title", "status", "review_state", "first_seen", "last_seen", "users", "source IPs", "rules",
        "alert_count", "anomaly_count", "event_count", "incident_id"]],
    hide_index=True, on_select="rerun", selection_mode="single-row", key="incident_table",
    alt="Correlated incidents with severity, status, involved users and source IPs")
if not sel.selection.rows:
    st.stop()
iid = df.iloc[sel.selection.rows[0]]["incident_id"]

try:
    d = get(f"/incidents/{iid}")
except ApiError as exc:
    st.error(str(exc))
    st.stop()
inc = d["incident"]

st.header(escape_markdown(inc["title"]), divider=True)
with st.container(horizontal=True):
    st.markdown(f"Severity {SEV_ICON[inc['severity']]}")
    st.markdown(f"Status **{inc['status']}**")
    st.markdown(f"Review **{inc['review_state']}**")
    st.markdown(f"`{iid}`")

tab_names = ["Summary", "Timeline and evidence", "Investigation", "Report", "Review"]
section = st.segmented_control("Section", tab_names, default="Summary", key=f"section_{iid}",
                               label_visibility="collapsed") or "Summary"

if section == "Summary":
    a, b = st.columns(2)
    with a, st.container(border=True):
        st.markdown("**Why this severity**")
        for r in inc["severity_rationale"]:
            st.markdown(f"- {escape_markdown(r)}")
    with b, st.container(border=True):
        st.markdown("**Why these signals were grouped**")
        for r in inc["correlation_rationale"]:
            st.markdown(f"- {escape_markdown(r)}")
    st.markdown("**Entities**")
    st.json(inc["entities"], expanded=True)
    st.markdown(f"**Rule alerts ({len(d['alerts'])})**")
    for al in d["alerts"]:
        with st.expander(f"{al['rule_id']} · {al['severity']} · {escape_markdown(al['title'])}"):
            st.write(escape_markdown(al["explanation"]))
            st.json(al["observed"], expanded=False)
    if d["anomalies"]:
        st.markdown(f"**ML anomaly windows ({len(d['anomalies'])})**")
        an = pd.DataFrame(d["anomalies"])
        an["top_contributors"] = an["top_features"].apply(
            lambda f: ", ".join(f"{x['feature']} ({x['z_score']:+.1f}σ)" for x in f[:3]))
        st.dataframe(an[["window_start", "entity", "anomaly_score", "threshold", "priority", "top_contributors",
                         "priority_reason"]],
                     hide_index=True, alt="Anomalous account-hour windows attached to this incident")
        st.caption(d["anomalies"][0]["limitations"])

if section == "Timeline and evidence":
    tl = pd.DataFrame(d["timeline"])
    st.caption(f"{d['timeline_total']} events" + (f" (showing {len(tl)})" if len(tl) < d["timeline_total"] else "")
               + ". Select an event to inspect the stored normalised record and its raw source fields.")
    tl["flagged_by"] = tl["alert_ids"].apply(lambda x: len(x))
    ev_sel = st.dataframe(
        tl[["timestamp", "event_category", "event_type", "outcome", "user", "src_ip", "dst_ip", "host", "flagged_by",
            "event_id"]], hide_index=True, on_select="rerun", selection_mode="single-row", key=f"tl_{iid}",
        column_config={"flagged_by": st.column_config.NumberColumn("alerts", help="Rule alerts citing this event")},
        alt="Chronological timeline of the incident's events")
    if ev_sel.selection.rows:
        eid = tl.iloc[ev_sel.selection.rows[0]]["event_id"]
        try:
            ev = get(f"/events/{eid}")
        except ApiError as exc:
            st.error(str(exc))
        else:
            with st.container(border=True):
                st.markdown(f"**Event `{eid}`** from `{ev['source_file']}` record {ev['source_record_index']}")
                if ev.get("quality_flags"):
                    st.warning(", ".join(ev["quality_flags"]), title="Data quality flags")
                st.caption("Raw fields are untrusted log content shown as data.")
                st.json(ev, expanded=False)

if section == "Investigation":
    st.caption("The investigation combines rule alerts, ML assessments, retrieved knowledge and ATT&CK mapping. "
               "Every reference is validated against stored evidence; unsupported content is removed and listed.")
    if st.button("Run investigation", icon=":material/search_insights:", type="primary", key=f"inv_{iid}"):
        with st.spinner("Investigating… (an LLM call can take a minute)"):
            try:
                post(f"/incidents/{iid}/investigate")
                st.rerun()
            except ApiError as exc:
                st.error(str(exc), title="Investigation failed")
    invs = get(f"/incidents/{iid}/investigations")
    if not invs:
        st.info("No investigation yet for this incident.")
    else:
        opts = {v["investigation_id"]: f"{v['created_at'][:19]} · {v['provider']}" for v in invs}
        pick = st.selectbox("Investigation", list(opts), format_func=lambda x: opts[x], key=f"invpick_{iid}")
        v = next(x for x in invs if x["investigation_id"] == pick)
        o = escape_markdown(v["output"])  # may quote untrusted log text
        if v["is_llm_generated"]:
            st.info(f"Generated by `{v['provider']}` / `{v['model']}` and validated against stored evidence.",
                    title="LLM-assisted analysis")
        else:
            st.info("Produced by the deterministic offline analyst (templates over validated evidence, no LLM).",
                    title="Offline analysis")
        if v.get("fallback_reason"):
            st.warning(escape_markdown(v["fallback_reason"]), title="Fallback used")
        val = v["validation"]
        if val["valid"]:
            st.success(f"Checked {val['checked_event_ids']} event references, {val['checked_citations']} citations "
                       f"and {val['checked_techniques']} techniques. No issues.", title="Evidence validation passed")
        else:
            st.warning(f"{len(val['issues'])} issues; {val['removed_references']} unsupported references removed.",
                       title="Evidence validation corrected the output")
            st.dataframe(pd.DataFrame(val["issues"]), hide_index=True, alt="Validation issues found and corrected")

        st.subheader("Summary")
        st.write(o["summary"])
        st.subheader("Observed evidence")
        for e in o["observed_evidence"]:
            st.markdown(f"- {e['description']}  \n  :gray[events: {', '.join(e['event_ids'][:6])}"
                        f"{' …' if len(e['event_ids']) > 6 else ''}]")
        st.subheader("Hypotheses (not conclusions)")
        for h in o["hypotheses"]:
            st.markdown(f"- {h['statement']} — confidence **{h['confidence']}**")
        st.subheader("MITRE ATT&CK mapping")
        if o["mitre_mappings"]:
            mm = pd.DataFrame(o["mitre_mappings"])
            mm["evidence"] = mm["evidence_event_ids"].apply(len)
            st.dataframe(mm[["technique_id", "technique_name", "confidence", "is_hypothesis", "rationale",
                             "evidence"]], hide_index=True,
                         alt="Candidate ATT&CK techniques with confidence and rationale")
        else:
            st.caption("No technique mapping supported by the evidence.")
        st.subheader("ML assessment")
        st.write(o["ml_assessment"]["summary"])
        st.caption(o["ml_assessment"]["limitations"])
        st.subheader("Knowledge used")
        cits = {c["citation_id"]: c for c in v["retrieved_citations"]}
        for k in o["knowledge"]:
            c = cits.get(k["citation_id"], {})
            st.markdown(f"- **[{k['citation_id']}]** {c.get('title', '')} — {k['relevance']}  \n  {c.get('url', '')}")
        excluded = [c for c in v["retrieved_citations"] if c.get("excluded")]
        if excluded:
            st.caption(f"{len(excluded)} retrieved passage(s) withheld because they contained instruction-like text.")
        st.subheader("Recommended next steps")
        for s in o["recommended_steps"]:
            st.markdown(f"- {s}")
        st.caption("Containment actions require approval by an authorised human. This tool takes no actions.")
        st.subheader("Uncertainty and missing evidence")
        st.write(o["uncertainty"])
        for m in o["missing_evidence"]:
            st.markdown(f"- {m}")

if section == "Report":
    invs = get(f"/incidents/{iid}/investigations")
    if not invs:
        st.info("Run an investigation first; reports are built from a validated investigation.")
    else:
        if st.button("Generate report from latest investigation", icon=":material/description:",
                     key=f"rep_{iid}"):
            try:
                post(f"/incidents/{iid}/report")
            except ApiError as exc:
                st.error(str(exc))
        reps = get("/reports", (("incident_id", iid),))
        if not reps:
            st.caption("No reports yet.")
        else:
            r = reps[0]
            rid = r["report_id"]
            st.markdown(f"Latest report `{rid}` generated {r['created_at'][:19]}")
            def fetch(f: str, r_id: str = rid) -> bytes:
                return get_text(f"/reports/{r_id}", {"format": f})

            with st.container(horizontal=True):
                for fmt, ext, mime in (("markdown", "md", "text/markdown"), ("html", "html", "text/html"),
                                       ("json", "json", "application/json")):
                    st.download_button(f"Download {ext.upper()}",
                                       data=functools.partial(fetch, fmt),
                                       file_name=f"{rid}.{ext}", mime=mime, icon=":material/download:",
                                       key=f"dl_{rid}_{fmt}", on_click="ignore")
            with st.expander("Preview (Markdown)"):
                st.markdown(get_text(f"/reports/{rid}", {"format": "markdown"}).decode("utf-8"))

if section == "Review":
    st.caption("Record the analyst decision. Reviews are stored with the incident history.")
    with st.form(f"review_{iid}"):
        analyst = st.text_input("Analyst name", max_chars=100)
        status = st.selectbox("Status", STATUSES, index=STATUSES.index(inc["status"])
                              if inc["status"] in STATUSES else 0)
        rstate = st.selectbox("Review decision", REVIEW_STATES, index=REVIEW_STATES.index(inc["review_state"]))
        notes = st.text_area("Notes", max_chars=5000)
        if st.form_submit_button("Save review", icon=":material/save:", type="primary"):
            if not analyst.strip():
                st.error("Analyst name is required.")
            else:
                try:
                    post(f"/incidents/{iid}/review", json={"analyst": analyst.strip(), "status": status,
                                                           "review_state": rstate, "notes": notes})
                    st.success("Review saved.")
                except ApiError as exc:
                    st.error(str(exc))
    revs = get(f"/incidents/{iid}/reviews")
    if revs:
        st.dataframe(pd.DataFrame(revs)[["created_at", "analyst", "status", "review_state", "notes"]],
                     hide_index=True, alt="Review history for this incident")
