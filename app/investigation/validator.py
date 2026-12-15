"""Evidence validation of investigation output.

Every event ID, alert ID, assessment ID, citation ID and ATT&CK technique is
checked against stored/retrieved records. Unsupported references are removed and
reported. Free text is checked for IP addresses, timestamps and event IDs that do
not appear in the evidence, and for language that overstates certainty.
"""

from __future__ import annotations

import ipaddress
import re

from app.investigation.context import InvestigationContext
from app.investigation.mitre import AttackCatalog
from app.rag.safety import detect_injection
from app.schemas.investigation import InvestigationOutput, ValidationIssue, ValidationReport

IP_RX = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")  # allows a sentence-ending period
TS_RX = re.compile(r"\b(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}):(\d{2}))?")
EVT_RX = re.compile(r"\bevt_[0-9a-f]{20}\b")
OVERCLAIM_RX = re.compile(
    r"\b(confirmed|definite(?:ly)?|certainly|undoubtedly|proven)\s+(an?\s+)?(cyber[- ]?)?"
    r"(attack|compromise[d]?|breach(?:ed)?|intrusion|malicious|hack(?:ed)?)\b", re.I)
OFFENSIVE_RX = re.compile(r"\b(hack[- ]?back|counter[- ]?attack|exploit (the|their)|scan (the )?attacker|"
                          r"launch (an )?attack|ddos)\b", re.I)
CONTAINMENT_RX = re.compile(r"\b(block|disable|isolate|quarantine|reset|revoke|lock|terminate|wipe|delete|"
                            r"shut ?down|remove)\b", re.I)
# Steps must be descriptions for a human, never commands to execute (e.g. copied from logs/documents).
COMMAND_RX = re.compile(r"(\b(curl|wget|powershell|pwsh|cmd(\.exe)?|bash|sh|nc|ncat|certutil|bitsadmin|"
                        r"invoke-webrequest|iex|invoke-expression|rm|del|format)\b.*(https?://|\||;|&&|\s--?[a-z]))|"
                        r"\|\s*(sh|bash)\b|`[^`]+`", re.I)
NEGATION_RX = re.compile(r"\b(not|no|never|without|nor|cannot|isn't|is not)\b(\s+\w+)?\s*$")
APPROVAL_NOTE = " (requires approval by an authorised human under the approved playbook)"


class EvidenceValidator:
    def __init__(self, catalog: AttackCatalog):
        self.catalog = catalog

    def validate(self, out: InvestigationOutput, ctx: InvestigationContext) -> tuple[InvestigationOutput, ValidationReport]:
        o = out.model_copy(deep=True)
        issues: list[ValidationIssue] = []
        removed = 0
        ev_ok, al_ok, as_ok, cit_ok = (ctx.valid_event_ids, ctx.valid_alert_ids, ctx.valid_assessment_ids,
                                       ctx.valid_citation_ids)
        checked_events = checked_cits = checked_tech = 0

        def filt(ids: list[str], allowed: set[str], kind: str, where: str) -> list[str]:
            nonlocal removed, checked_events, checked_cits
            keep = []
            for i in ids:
                if kind == "event_id":
                    checked_events += 1
                if kind == "citation_id":
                    checked_cits += 1
                if i in allowed:
                    keep.append(i)
                else:
                    removed += 1
                    issues.append(ValidationIssue(kind=f"unsupported_{kind}", detail=f"'{i}' removed", location=where))
            return list(dict.fromkeys(keep))

        # observed evidence must reference stored incident events
        new_ev = []
        for n, item in enumerate(o.observed_evidence):
            had = bool(item.event_ids)
            item.event_ids = filt(item.event_ids, ev_ok, "event_id", f"observed_evidence[{n}]")
            if not item.event_ids:
                removed += 1
                issues.append(ValidationIssue(
                    kind="ungrounded_evidence",
                    detail="evidence item dropped: " + ("all event IDs were invalid" if had else "no event IDs given"),
                    location=f"observed_evidence[{n}]"))
                continue
            new_ev.append(item)
        o.observed_evidence = new_ev

        for n, h in enumerate(o.hypotheses):
            h.supporting_event_ids = filt(h.supporting_event_ids, ev_ok, "event_id", f"hypotheses[{n}]")
            h.label = "hypothesis"
            if not h.supporting_event_ids and h.confidence != "low":
                h.confidence = "low"
                issues.append(ValidationIssue(kind="hypothesis_without_evidence",
                                              detail="confidence lowered to 'low'", location=f"hypotheses[{n}]"))

        keep_rf = []
        for n, rf in enumerate(o.rule_findings):
            if rf.alert_id in al_ok:
                keep_rf.append(rf)
            else:
                removed += 1
                issues.append(ValidationIssue(kind="unsupported_alert_id", detail=f"'{rf.alert_id}' removed",
                                              location=f"rule_findings[{n}]"))
        o.rule_findings = keep_rf
        o.ml_assessment.assessment_ids = filt(o.ml_assessment.assessment_ids, as_ok, "assessment_id", "ml_assessment")

        keep_k = []
        for n, k in enumerate(o.knowledge):
            if filt([k.citation_id], cit_ok, "citation_id", f"knowledge[{n}]"):
                keep_k.append(k)
        o.knowledge = keep_k

        keep_m = []
        for n, m in enumerate(o.mitre_mappings):
            loc = f"mitre_mappings[{n}]"
            checked_tech += 1
            if m.technique_id not in self.catalog:
                removed += 1
                issues.append(ValidationIssue(kind="unknown_technique",
                                              detail=f"{m.technique_id} not in ATT&CK catalog; removed", location=loc))
                continue
            official = self.catalog.name(m.technique_id)
            if official and m.technique_name.strip().lower() != official.lower():
                issues.append(ValidationIssue(kind="technique_name_corrected",
                                              detail=f"'{m.technique_name}' -> '{official}'", location=loc))
                m.technique_name = official
            m.evidence_event_ids = filt(m.evidence_event_ids, ev_ok, "event_id", loc)
            m.alert_ids = filt(m.alert_ids, al_ok, "alert_id", loc)
            m.citation_ids = filt(m.citation_ids, cit_ok, "citation_id", loc)
            if not m.evidence_event_ids and not m.alert_ids:
                removed += 1
                issues.append(ValidationIssue(kind="unsupported_mapping",
                                              detail=f"{m.technique_id} has no valid evidence; removed", location=loc))
                continue
            if m.confidence != "high" or not m.evidence_event_ids:
                if not m.is_hypothesis:
                    issues.append(ValidationIssue(kind="mapping_marked_hypothesis",
                                                  detail="evidence incomplete; is_hypothesis set true", location=loc))
                m.is_hypothesis = True
            keep_m.append(m)
        o.mitre_mappings = keep_m

        # free-text checks
        known_ips, known_minutes, known_dates = ctx.known_ips, ctx.known_minutes, ctx.known_dates

        def check_text(text: str, where: str) -> str:
            def ip_sub(mm: re.Match) -> str:
                ip = mm.group(0)
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    return ip
                if ip in known_ips:
                    return ip
                issues.append(ValidationIssue(kind="unsupported_ip", detail=f"{ip} not in evidence; redacted",
                                              location=where))
                return "[unverified IP removed]"

            def ts_sub(mm: re.Match) -> str:
                date, hh, mi = mm.group(1), mm.group(2), mm.group(3)
                ok = ((f"{date}T{hh}:{mi}" in known_minutes)
                      or (mi == "00" and any(m.startswith(f"{date}T{hh}:") for m in known_minutes))
                      ) if hh else (date in known_dates)
                if ok:
                    return mm.group(0)
                issues.append(ValidationIssue(kind="unsupported_timestamp",
                                              detail=f"{mm.group(0)} not in evidence", location=where))
                return mm.group(0) + " [unverified time]"

            def evt_sub(mm: re.Match) -> str:
                if mm.group(0) in ev_ok:
                    return mm.group(0)
                issues.append(ValidationIssue(kind="unsupported_event_id_in_text",
                                              detail=f"{mm.group(0)} redacted", location=where))
                return "[unverified event removed]"

            def over_sub(mm: re.Match) -> str:
                before = mm.string[max(0, mm.start() - 15): mm.start()].lower()
                if NEGATION_RX.search(before):
                    return mm.group(0)  # negated ("not a confirmed attack") is the desired framing
                issues.append(ValidationIssue(kind="overclaiming_language",
                                              detail=f"'{mm.group(0)}' rewritten", location=where))
                return "possible " + mm.group(4)

            text = IP_RX.sub(ip_sub, text)
            text = TS_RX.sub(ts_sub, text)
            text = EVT_RX.sub(evt_sub, text)
            return OVERCLAIM_RX.sub(over_sub, text)

        o.summary = check_text(o.summary, "summary")
        o.uncertainty = check_text(o.uncertainty, "uncertainty")
        o.ml_assessment.summary = check_text(o.ml_assessment.summary, "ml_assessment.summary")
        for n, it in enumerate(o.observed_evidence):
            it.description = check_text(it.description, f"observed_evidence[{n}]")
        for n, h in enumerate(o.hypotheses):
            h.statement = check_text(h.statement, f"hypotheses[{n}]")
        for n, rf in enumerate(o.rule_findings):
            rf.interpretation = check_text(rf.interpretation, f"rule_findings[{n}]")
        for n, m in enumerate(o.mitre_mappings):
            m.rationale = check_text(m.rationale, f"mitre_mappings[{n}]")
        o.missing_evidence = [check_text(x, f"missing_evidence[{n}]") for n, x in enumerate(o.missing_evidence)]

        steps = []
        for n, s in enumerate(o.recommended_steps):
            s = check_text(s, f"recommended_steps[{n}]")
            if COMMAND_RX.search(s) or detect_injection(s):
                removed += 1
                issues.append(ValidationIssue(kind="unsafe_step_removed",
                                              detail="step contained an executable command or instruction-like "
                                                     "text and was removed", location=f"recommended_steps[{n}]"))
                continue
            if OFFENSIVE_RX.search(s):
                removed += 1
                issues.append(ValidationIssue(kind="offensive_step_removed", detail=s[:120],
                                              location=f"recommended_steps[{n}]"))
                continue
            if CONTAINMENT_RX.search(s) and "approv" not in s.lower():
                s += APPROVAL_NOTE
            steps.append(s)
        o.recommended_steps = steps

        if not o.human_review_required:
            issues.append(ValidationIssue(kind="human_review_enforced",
                                          detail="human_review_required forced to true", location="human_review_required"))
        o.human_review_required = True
        report = ValidationReport(valid=not issues, issues=issues, removed_references=removed,
                                  checked_event_ids=checked_events, checked_citations=checked_cits,
                                  checked_techniques=checked_tech)
        return o, report
