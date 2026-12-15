import streamlit as st

from app.dashboard.api_client import ApiError, get

SOURCES = {"MITRE ATT&CK": "mitre_attack", "NIST": "nist", "Playbooks": "curated",
           "Historical examples (synthetic)": "historical_example"}

with st.container(horizontal=True, vertical_alignment="bottom"):
    q = st.text_input("Search the security knowledge base", placeholder="e.g. password spraying from one source",
                      key="kb_q", width="stretch")
    k = st.number_input("Results", 1, 20, 5, key="kb_k", width=110)
srcs = st.pills("Sources", list(SOURCES), selection_mode="multi", key="kb_src")

if q and len(q.strip()) >= 2:
    params = [("q", q.strip()), ("k", int(k))] + [("source_type", SOURCES[s]) for s in srcs or []]
    try:
        res = get("/knowledge/search", tuple(params))
    except ApiError as exc:
        st.error(str(exc), title="Knowledge search unavailable")
        st.stop()
    st.caption(f"{len(res['results'])} passages · embedder `{res['embedder']}` · cosine similarity")
    for r in res["results"]:
        with st.container(border=True):
            loc = f"page {r['page']}" if r.get("page") else r.get("section") or ""
            st.markdown(f"**{r['title']}** — {loc}  \n:gray[{r['publisher']} · score {r['score']:.3f} · "
                        f"`{r['citation_id']}`]")
            if r["injection_suspected"]:
                st.warning("This passage contains instruction-like text. It is excluded from investigations.",
                           title="Flagged passage")
            st.text(r["text"])
            if r["url"].startswith("http"):
                st.markdown(f"[Source]({r['url']})")
            else:  # project-authored notes are files in this repository, not web pages
                st.caption(f"Source: `{r['url']}`")
else:
    st.caption("Passages come from public sources (MITRE ATT&CK, NIST SP 800-61/63B/92) and the project's curated "
               "playbooks. Each result keeps its citation ID, title, section or page, and URL.")
