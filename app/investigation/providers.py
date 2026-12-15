"""Investigation providers.

* OfflineAnalyst - deterministic, template-based analysis built only from the
  validated evidence context. It is NOT an LLM and says so in its output metadata.
  Used when no LLM is configured and as the safe fallback when the LLM fails.
* AnthropicProvider - real LLM integration (Claude via the official SDK).

A mock LLM for tests lives in tests/ and is never used by the application.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

from pydantic import ValidationError

from app.core.logging import get_logger
from app.investigation.context import InvestigationContext
from app.investigation.prompts import SYSTEM_PROMPT, build_user_prompt
from app.ml.model import LIMITATIONS as ML_LIMITATIONS
from app.schemas.investigation import (EvidenceItem, Hypothesis, InvestigationOutput, KnowledgeReference,
                                       MLAssessmentSummary, RuleFinding)

log = get_logger(__name__)


class ProviderError(Exception):
    """Raised when a provider cannot produce a schema-valid output."""


@dataclass
class ProviderResult:
    output: InvestigationOutput
    provider: str
    model: str | None
    is_llm_generated: bool
    raw_text: str | None = None


class InvestigationProvider(Protocol):
    name: str

    def investigate(self, ctx: InvestigationContext) -> ProviderResult: ...


def parse_llm_json(text: str) -> InvestigationOutput:
    """Extract and validate the JSON object from an LLM response."""
    t = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if fence:
        t = fence.group(1)
    else:
        start, end = t.find("{"), t.rfind("}")
        if start == -1 or end <= start:
            raise ProviderError("no JSON object in LLM response")
        t = t[start: end + 1]
    try:
        data = json.loads(t)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"malformed JSON: {exc.msg}") from exc
    try:
        return InvestigationOutput.model_validate(data)
    except ValidationError as exc:
        raise ProviderError(f"schema validation failed: {exc.error_count()} error(s): "
                            f"{exc.errors()[0]['loc']} {exc.errors()[0]['msg']}") from exc


# --------------------------------------------------------------------------- offline
HYPOTHESES = {
    "AUTH-001": [("Someone may have been guessing the password of account '{user}' (malicious hypothesis).", "medium"),
                 ("The account owner, or a device with stale saved credentials, may have repeatedly entered a wrong "
                  "password (benign hypothesis).", "medium")],
    "AUTH-002": [("Source {ip} may have been password-spraying many accounts (malicious hypothesis).", "medium"),
                 ("A misconfigured application or a shared NAT/proxy address may explain failures across accounts "
                  "(benign hypothesis).", "low")],
    "AUTH-003": [("Account '{user}' may be targeted from distributed infrastructure or its credentials may be shared "
                  "(malicious hypothesis).", "low"),
                 ("VPN reconnects or mobile network changes may explain multiple source IPs (benign hypothesis).", "low")],
    "AUTH-004": [("Valid credentials of '{user}' may be used by someone other than the owner (malicious hypothesis).", "low"),
                 ("Travel, on-call work or a shift change may explain the unusual hour (benign hypothesis).", "medium")],
    "AUTH-005": [("A password guess for '{user}' may have succeeded (malicious hypothesis).", "medium"),
                 ("The user may have recovered a forgotten password after several attempts (benign hypothesis).", "medium")],
    "AUTH-006": [("Automated tooling may be authenticating as '{user}' (malicious hypothesis).", "low"),
                 ("A batch job or misconfigured client may cause the spike (benign hypothesis).", "medium")],
    "NET-001": [("Host {ip} may be performing network service discovery (malicious hypothesis).", "medium"),
                ("An authorised vulnerability scanner or inventory tool may explain the pattern (benign hypothesis).", "medium")],
    "SYS-001": [("The system change on {host} may be an attempt to keep access or remove evidence (malicious hypothesis).", "low"),
                ("The change may be an approved administrative action (benign hypothesis).", "medium")],
}
STEPS = {
    "AUTH-001": "Confirm with the owner of '{user}' through a trusted channel whether they had login problems at the time of the failures.",
    "AUTH-002": "List every account targeted by {ip} and check each for a later successful login from the same source.",
    "AUTH-003": "Determine whether the source IPs used by '{user}' belong to corporate VPN or known networks using authorised internal data.",
    "AUTH-004": "Confirm with the owner or manager of '{user}' whether the off-hours login was expected (travel, on-call).",
    "AUTH-005": "Review the session activity of '{user}' after the successful login (accessed resources, privilege changes, remote connections).",
    "AUTH-006": "Identify the client or job generating the authentication volume for '{user}'.",
    "NET-001": "Check whether {ip} is an authorised scanner and review the host for other signs of compromise; do not run counter-scans.",
    "SYS-001": "Verify the change on {host} against approved change records and check forwarded logs for the affected period.",
}
MISSING = {
    "AUTH": ["Identity-provider sign-in logs including MFA results for the involved accounts.",
             "VPN and proxy logs to attribute the source IPs.",
             "Confirmation from the account owner(s) via a trusted channel."],
    "NET": ["Endpoint telemetry from the source host.", "Firewall/flow logs showing which ports responded."],
    "SYS": ["Change-management records for the period.", "Centrally forwarded copies of affected logs."],
}


class OfflineAnalyst:
    """Deterministic evidence summariser. Not an LLM."""

    name = "offline-deterministic-analyst"

    def investigate(self, ctx: InvestigationContext) -> ProviderResult:
        inc = ctx.incident
        users = inc.entities.get("users", [])
        ips = inc.entities.get("src_ips", [])
        evidence: list[EvidenceItem] = []
        for a in ctx.alerts:
            evidence.append(EvidenceItem(description=f"[{a.rule_id}] {a.explanation}", event_ids=a.event_ids[:25]))
        covered = {e for a in ctx.alerts for e in a.event_ids} | {e for an in ctx.assessments for e in an.event_ids}
        follow = [e for e in inc.event_ids if e not in covered and e in ctx.valid_event_ids]
        if follow:
            evidence.append(EvidenceItem(
                description=f"{len(follow)} additional event(s) were linked by correlation as follow-on activity "
                            f"(see correlation rationale).", event_ids=follow[:25]))
        for an in ctx.assessments[:5]:
            feats = ", ".join(f"{f['feature']}={f['value']} (z={f['z_score']})" for f in an.top_features[:3])
            evidence.append(EvidenceItem(
                description=f"ML window for account '{an.entity}' starting {an.window_start:%Y-%m-%d %H:%M} UTC "
                            f"scored {an.anomaly_score:.3f} (threshold {an.threshold:.3f}); largest deviations: {feats}."
                            + (f" Low priority. {an.priority_reason}" if an.priority == "low" else ""),
                event_ids=an.event_ids[:25]))

        hyps: list[Hypothesis] = []
        steps: list[str] = []
        for rule_id in inc.rule_ids:
            alert = next(a for a in ctx.alerts if a.rule_id == rule_id)
            fill = {"user": alert.entities.get("user") or (users[0] if users else "unknown"),
                    "ip": alert.entities.get("src_ip") or ((alert.entities.get("src_ips") or ips or ["unknown"])[0]),
                    "host": alert.entities.get("host") or "the affected host"}
            for stmt, conf in HYPOTHESES.get(rule_id, []):
                hyps.append(Hypothesis(statement=stmt.format(**fill), supporting_event_ids=alert.event_ids[:10],
                                       confidence=conf))
            if rule_id in STEPS:
                steps.append(STEPS[rule_id].format(**fill))
        if not inc.rule_ids:
            ev = ctx.assessments[0].event_ids[:10] if ctx.assessments else []
            hyps.append(Hypothesis(statement="The account's behaviour deviates from its learned pattern; this may "
                                             "reflect misuse or a legitimate change in behaviour (hypothesis).",
                                   supporting_event_ids=ev, confidence="low"))
        steps += [
            "Review the authentication history of the involved account(s) for at least the previous 30 days.",
            "Investigate the involved source IP activity using authorised internal data sources only.",
            "Follow the organisation's approved incident response playbook; any containment action such as a "
            "password reset, session revocation or blocking requires approval by an authorised person.",
            "Record the analyst decision and rationale in the incident review.",
        ]

        if ctx.assessments:
            top = max(ctx.assessments, key=lambda a: a.anomaly_score)
            n_low = sum(a.priority == "low" for a in ctx.assessments)
            ml = MLAssessmentSummary(
                summary=f"{len(ctx.assessments)} account-hour window(s) were flagged by {top.model_name} "
                        f"({top.model_version}). Highest score {top.anomaly_score:.3f} for '{top.entity}' "
                        f"(threshold {top.threshold:.3f})."
                        + (f" {n_low} window(s) are low priority (likely mistyped password)." if n_low else ""),
                assessment_ids=[a.assessment_id for a in ctx.assessments], limitations=ML_LIMITATIONS)
        else:
            ml = MLAssessmentSummary(
                summary=("No anomalous ML window overlaps this incident." if ctx.ml_available
                         else "No ML model is available, so no anomaly assessment was made."),
                assessment_ids=[], limitations=ML_LIMITATIONS)

        knowledge = [KnowledgeReference(
            citation_id=k["chunk_id"],
            relevance=(f"Retrieved for: {k['query'][:160]}" + (f" (similarity {k['score']:.2f})" if k.get("score") else "")))
            for k in ctx.knowledge]

        missing: list[str] = []
        prefixes = {r.split("-")[0] for r in inc.rule_ids} or {"AUTH"}
        for p in sorted(prefixes):
            missing += MISSING.get(p, [])
        if len(inc.event_ids) > len(ctx.events):
            missing.append(f"Only {len(ctx.events)} of {len(inc.event_ids)} events are summarised here; review the "
                           f"full timeline in the evidence explorer.")
        if not ctx.knowledge_available:
            missing.append("The knowledge base index is unavailable, so no reference material was retrieved.")
        uncertainty = ("Conclusions are limited to the ingested logs. Each signal has plausible benign explanations "
                       "listed as hypotheses. Rule thresholds and the anomaly model were tuned on synthetic data. "
                       "No finding here confirms malicious activity; a human analyst must review the evidence.")
        if ctx.log_injection_event_ids:
            uncertainty += (" Some log fields contain instruction-like text; they were treated strictly as data "
                            f"({len(ctx.log_injection_event_ids)} event(s)).")
        summary = (f"{inc.title}. Severity '{inc.severity}' under the configured criteria. "
                   f"{len(ctx.alerts)} rule-based alert(s) ({', '.join(inc.rule_ids) or 'none'}) and "
                   f"{len(ctx.assessments)} anomalous ML window(s) cover {len(inc.event_ids)} event(s) between "
                   f"{inc.first_seen:%Y-%m-%d %H:%M} and {inc.last_seen:%Y-%m-%d %H:%M} UTC involving account(s) "
                   f"{', '.join(users[:5]) or 'n/a'} and source IP(s) {', '.join(ips[:5]) or 'n/a'}. "
                   f"These are signals for analyst review, not a confirmed attack.")
        out = InvestigationOutput(
            summary=summary, observed_evidence=evidence, hypotheses=hyps,
            rule_findings=[RuleFinding(alert_id=a.alert_id,
                                       interpretation=f"{a.rule_name} ({a.severity}). {a.rationale}")
                           for a in ctx.alerts],
            ml_assessment=ml, knowledge=knowledge, mitre_mappings=list(ctx.mitre_candidates),
            missing_evidence=missing, uncertainty=uncertainty, recommended_steps=steps, human_review_required=True)
        return ProviderResult(output=out, provider=self.name, model=None, is_llm_generated=False)


# ------------------------------------------------------------------------- anthropic
class AnthropicProvider:
    """Claude via the official Anthropic SDK. Credentials are resolved by the SDK
    from the environment (ANTHROPIC_API_KEY or an `ant auth login` profile)."""

    name = "anthropic"

    def __init__(self, model: str, effort: str = "medium", max_tokens: int = 16000, timeout: float = 180.0,
                 client=None):
        import anthropic

        self._anthropic = anthropic
        self.client = client or anthropic.Anthropic(timeout=timeout, max_retries=2)
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens

    def _call(self, messages: list[dict]) -> str:
        a = self._anthropic
        try:
            resp = self.client.beta.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=SYSTEM_PROMPT,
                messages=messages,
                output_config={"effort": self.effort},
                betas=["server-side-fallback-2026-07-01"],
                extra_body={"fallbacks": "default"},
            )
        except a.AuthenticationError as exc:
            raise ProviderError("LLM authentication failed (check ANTHROPIC_API_KEY or `ant auth login`)") from exc
        except a.PermissionDeniedError as exc:
            raise ProviderError("LLM permission denied for this model") from exc
        except a.NotFoundError as exc:
            raise ProviderError(f"LLM model or endpoint not found: {self.model}") from exc
        except a.RateLimitError as exc:
            raise ProviderError("LLM rate limited after retries") from exc
        except a.APIStatusError as exc:
            raise ProviderError(f"LLM API error {exc.status_code}") from exc
        except a.APIConnectionError as exc:
            raise ProviderError("LLM connection error") from exc
        if resp.stop_reason == "refusal":
            cat = getattr(getattr(resp, "stop_details", None), "category", None)
            raise ProviderError(f"LLM declined the request (refusal, category={cat})")
        if resp.stop_reason == "max_tokens":
            raise ProviderError("LLM output truncated (max_tokens)")
        return "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")

    def investigate(self, ctx: InvestigationContext) -> ProviderResult:
        user = build_user_prompt(ctx)
        text = self._call([{"role": "user", "content": user}])
        try:
            out = parse_llm_json(text)
        except ProviderError as first:
            log.warning("LLM output invalid (%s); retrying once with the error", first)
            # Retry as a fresh single-turn request (no replay of the rejected assistant turn, so
            # no thinking blocks need to be carried over), stating why the first answer failed.
            retry = (user + f"\n\nNOTE: a previous answer to this request was rejected by the validator: {first}. "
                     f"Return only one JSON object that matches the schema.")
            text = self._call([{"role": "user", "content": retry}])
            out = parse_llm_json(text)
        return ProviderResult(output=out, provider=self.name, model=self.model, is_llm_generated=True, raw_text=text)
