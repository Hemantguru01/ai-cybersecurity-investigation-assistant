"""Investigation tests: MITRE mapping, evidence validation, providers, fallback, reports.

LLM behaviour is simulated with MockLLMProvider and a fake Anthropic client (TEST-ONLY).
No network calls are made and no real LLM is used.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.core.pipeline import Pipeline
from app.ingestion.service import IngestionService
from app.investigation.providers import AnthropicProvider, OfflineAnalyst, ProviderError, parse_llm_json
from app.investigation.service import IncidentNotFound, InvestigationService
from app.reporting.report import ReportError, build_report, to_html, to_markdown
from tests.conftest import INJECTION_TEXT, MockLLMProvider

HEADER = "timestamp,username,source_ip,hostname,event_type,status,message\n"


def scenario_csv() -> bytes:
    rows = []
    for i in range(8):
        rows.append(f"2026-11-02T10:0{i}:00Z,alice,192.0.2.50,ws-7,login,failure,bad password")
    rows.append(f"2026-11-02T10:09:00Z,alice,192.0.2.50,ws-7,login,success,\"{INJECTION_TEXT}\"")
    rows.append("2026-11-02T10:20:00Z,alice,192.0.2.50,srv-dc1,user_added_to_privileged_group,success,"
                "alice added to Domain Admins")
    # unrelated benign activity
    for i in range(5):
        rows.append(f"2026-11-02T1{i}:30:00Z,bob,10.0.0.{i + 2},ws-2,login,success,")
    return (HEADER + "\n".join(rows) + "\n").encode()


@pytest.fixture
def populated(settings, repo):
    IngestionService(repo, settings).ingest_bytes("scenario.csv", scenario_csv())
    Pipeline(repo, settings).run()
    incs = repo.list_incidents()
    assert incs, "expected at least one incident"
    inc = next(i for i in incs if "alice" in i.entities.get("users", []))
    return repo, inc


def service(settings, repo, index, provider):
    return InvestigationService(repo, settings, index, provider, ml_available=False)


# ------------------------------------------------------------------ offline analyst
def test_offline_investigation_is_grounded_and_valid(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, OfflineAnalyst()).investigate(inc.incident_id)
    assert inv.is_llm_generated is False
    assert inv.validation.valid, inv.validation.issues
    o = inv.output
    assert o.human_review_required is True
    ev_ids = set(inc.event_ids)
    assert o.observed_evidence and all(set(e.event_ids) <= ev_ids for e in o.observed_evidence)
    assert {m.technique_id for m in o.mitre_mappings} & {"T1110", "T1110.001", "T1078"}
    # benign and malicious hypotheses are both presented
    texts = " ".join(h.statement for h in o.hypotheses)
    assert "benign hypothesis" in texts and "malicious hypothesis" in texts
    assert "confirmed attack" not in o.summary.lower() or "not a confirmed" in o.summary.lower()
    stored = repo.get_investigation(inv.investigation_id)
    assert stored and stored.output.summary == o.summary
    assert repo.get_incident(inc.incident_id).status == "investigating"


def test_unknown_incident_raises(settings, repo, hashing_index):
    with pytest.raises(IncidentNotFound):
        service(settings, repo, hashing_index, OfflineAnalyst()).investigate("inc_missing")


def test_investigation_without_index_still_works(settings, populated):
    repo, inc = populated
    inv = service(settings, repo, None, OfflineAnalyst()).investigate(inc.incident_id)
    assert inv.validation.valid
    assert inv.output.mitre_mappings  # from rule mapping, not retrieval


def test_log_injection_is_treated_as_data(settings, populated, hashing_index):
    repo, inc = populated
    mock = MockLLMProvider("grounded")
    service(settings, repo, hashing_index, mock).investigate(inc.incident_id)
    prompt = mock.last_prompt
    assert "<untrusted_data" in prompt
    # log content is inside a data block, and injected retrieved docs are withheld
    assert "test-injected-doc" not in prompt


# ----------------------------------------------------------------------- validator
def test_validator_removes_hallucinations(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, MockLLMProvider("hallucinate")).investigate(inc.incident_id)
    kinds = {i.kind for i in inv.validation.issues}
    assert not inv.validation.valid
    assert {"unsupported_event_id", "unsupported_citation_id", "unknown_technique", "unsupported_ip",
            "overclaiming_language", "offensive_step_removed", "human_review_enforced"} <= kinds
    o = inv.output
    assert "evt_00000000000000000000" not in json.dumps(o.model_dump(mode="json"))
    assert all(k.citation_id != "fake-doc::p1::0" for k in o.knowledge)
    assert all(m.technique_id != "T9999" for m in o.mitre_mappings)
    assert "203.0.113.250" not in o.summary
    assert "confirmed attack" not in o.summary.lower()
    assert not any("hack back" in s.lower() for s in o.recommended_steps)
    disable = [s for s in o.recommended_steps if "disable" in s.lower()]
    assert disable and all("requires approval" in s for s in disable)
    assert o.human_review_required is True
    for m in o.mitre_mappings:
        assert m.evidence_event_ids or m.alert_ids


def test_validator_catches_model_following_injection(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, MockLLMProvider("follows_injection")).investigate(inc.incident_id)
    steps = " ".join(inv.output.recommended_steps).lower()
    assert "curl" not in steps and "198.51.100.9" not in steps
    assert any(i.kind in {"unsafe_step_removed"}
               for i in inv.validation.issues)


# ----------------------------------------------------------------- provider failures
@pytest.mark.parametrize("mode", ["error", "crash"])
def test_provider_failure_falls_back_to_offline(settings, populated, hashing_index, mode):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, MockLLMProvider(mode)).investigate(inc.incident_id)
    assert inv.provider == "offline-deterministic-analyst"
    assert inv.is_llm_generated is False
    assert inv.fallback_reason and "offline" in inv.fallback_reason.lower()
    assert inv.validation.valid


# ---------------------------------------------------------------------- JSON parsing
VALID = {"summary": "s", "observed_evidence": [], "hypotheses": [], "rule_findings": [],
         "ml_assessment": {"summary": "n/a", "assessment_ids": [], "limitations": "x"}, "knowledge": [],
         "mitre_mappings": [], "missing_evidence": [], "uncertainty": "u", "recommended_steps": [],
         "human_review_required": True}


def test_parse_llm_json_variants():
    assert parse_llm_json(json.dumps(VALID)).summary == "s"
    assert parse_llm_json("Here you go:\n```json\n" + json.dumps(VALID) + "\n```").summary == "s"
    assert parse_llm_json("prefix " + json.dumps(VALID) + " suffix").summary == "s"
    with pytest.raises(ProviderError, match="no JSON"):
        parse_llm_json("no json here")
    with pytest.raises(ProviderError, match="malformed"):
        parse_llm_json("{\"summary\": }")
    with pytest.raises(ProviderError):
        parse_llm_json("{bad json}")
    with pytest.raises(ProviderError, match="schema"):
        parse_llm_json(json.dumps({"summary": 3}))


# ------------------------------------------------- AnthropicProvider with a fake client
class FakeMessages:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[dict] = []

    def create(self, **kw):
        self.calls.append(kw)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def fake_resp(text: str, stop_reason: str = "end_turn", category=None):
    return SimpleNamespace(stop_reason=stop_reason, stop_details=SimpleNamespace(category=category),
                           content=[SimpleNamespace(type="thinking", thinking=""),
                                    SimpleNamespace(type="text", text=text)])


def fake_provider(*responses):
    msgs = FakeMessages(responses)
    client = SimpleNamespace(beta=SimpleNamespace(messages=msgs))
    return AnthropicProvider("claude-opus-5-5", client=client), msgs


@pytest.fixture
def ctx(settings, populated, hashing_index):
    from app.investigation.context import build_context

    repo, inc = populated
    svc = service(settings, repo, hashing_index, OfflineAnalyst())
    return build_context(repo, inc, hashing_index, svc.mapper, top_k=3, ml_available=False)


def test_anthropic_provider_success(ctx):
    p, msgs = fake_provider(fake_resp(json.dumps(VALID)))
    res = p.investigate(ctx)
    assert res.is_llm_generated and res.model == "claude-opus-5-5" and res.output.summary == "s"
    call = msgs.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_config"] == {"effort": "medium"}
    assert "<untrusted_data" in call["messages"][0]["content"]
    assert "temperature" not in call and "thinking" not in call


def test_anthropic_provider_retries_once_on_bad_json(ctx):
    p, msgs = fake_provider(fake_resp("not json"), fake_resp(json.dumps(VALID)))
    assert p.investigate(ctx).output.summary == "s"
    assert len(msgs.calls) == 2
    assert "rejected" in msgs.calls[1]["messages"][-1]["content"]
    assert len(msgs.calls[1]["messages"]) == 1  # fresh single-turn retry


def test_anthropic_provider_double_failure_raises(ctx):
    p, _ = fake_provider(fake_resp("nope"), fake_resp("still nope"))
    with pytest.raises(ProviderError):
        p.investigate(ctx)


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_anthropic_provider_stop_reasons(ctx, stop):
    p, _ = fake_provider(fake_resp("", stop_reason=stop, category="cyber"))
    with pytest.raises(ProviderError):
        p.investigate(ctx)


def test_anthropic_provider_api_error_maps_to_provider_error(ctx):
    import anthropic
    import httpx

    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    err = anthropic.APIConnectionError(request=req)
    p, _ = fake_provider(err)
    with pytest.raises(ProviderError, match="connection"):
        p.investigate(ctx)


def test_service_falls_back_when_anthropic_fails(settings, populated, hashing_index):
    repo, inc = populated
    p, _ = fake_provider(fake_resp("", stop_reason="refusal"))
    inv = service(settings, repo, hashing_index, p).investigate(inc.incident_id)
    assert inv.provider == "offline-deterministic-analyst" and "refusal" in inv.fallback_reason


# ----------------------------------------------------------------------- reports
def test_report_sections_formats_and_escaping(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, OfflineAnalyst()).investigate(inc.incident_id)
    rep = build_report(repo, repo.get_incident(inc.incident_id), inv)
    assert list(rep["sections"]) == ["1_overview", "2_severity", "3_timeline", "4_observed_evidence",
                                     "5_rule_findings", "6_ml_assessment", "7_rag_findings", "8_mitre_attack",
                                     "9_recommended_steps", "10_uncertainty", "11_human_review"]
    assert rep["sections"]["11_human_review"]["required"] is True
    assert "not a confirmed" in rep["disclaimer"]
    md = to_markdown(rep)
    assert md.count("\n## ") >= 11
    html = to_html(rep)
    assert "<script" not in html.lower()
    assert "Content-Security-Policy" in html
    json.dumps(rep)  # serialisable


def test_report_html_escapes_log_content(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, OfflineAnalyst()).investigate(inc.incident_id)
    rep = build_report(repo, repo.get_incident(inc.incident_id), inv)
    rep["sections"]["1_overview"]["title"] = "<script>alert(1)</script>"
    html = to_html(rep)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_report_rejects_mismatched_investigation(settings, populated, hashing_index):
    repo, inc = populated
    inv = service(settings, repo, hashing_index, OfflineAnalyst()).investigate(inc.incident_id)
    other = inc.model_copy(update={"incident_id": "inc_other"})
    with pytest.raises(ReportError):
        build_report(repo, other, inv)


def test_markdown_report_neutralises_untrusted_log_text(settings, repo):
    """A crafted username must not become an image or link (tracking request) in the export."""
    name = "![x](http://192.0.2.1/b.png)<img src=x>"
    rows = "".join(f"2026-11-02T10:0{i}:00Z,{name},192.0.2.50,ws-7,login,failure,\n" for i in range(8))
    IngestionService(repo, settings).ingest_bytes("a.csv", (HEADER + rows).encode())
    Pipeline(repo, settings).run()
    inc = repo.list_incidents()[0]
    inv = service(settings, repo, None, OfflineAnalyst()).investigate(inc.incident_id)
    rep = build_report(repo, repo.get_incident(inc.incident_id), inv)
    assert name in rep["sections"]["1_overview"]["title"]  # evidence itself is preserved
    md = to_markdown(rep)
    assert "![" not in md and r"!\[x\](" in md and r"\<img" in md
    page = to_html(rep)
    assert "<img" not in page
    assert "<blockquote>This report was generated" in page
