"""Investigation orchestration: context -> provider -> validation -> storage."""

from __future__ import annotations

import time

from app.core.config import Settings, load_yaml_config
from app.core.logging import get_logger
from app.core.utils import make_id, utcnow
from app.database.repository import Repository
from app.investigation.context import build_context
from app.investigation.mitre import AttackCatalog, MitreMapper
from app.investigation.prompts import PROMPT_VERSION
from app.investigation.providers import (InvestigationProvider, OfflineAnalyst, ProviderError, ProviderResult)
from app.investigation.validator import EvidenceValidator
from app.rag.index import KnowledgeIndex
from app.schemas.investigation import Investigation

log = get_logger(__name__)


class IncidentNotFound(Exception):
    pass


class InvestigationService:
    def __init__(self, repo: Repository, settings: Settings, index: KnowledgeIndex | None,
                 provider: InvestigationProvider | None = None, ml_available: bool = True):
        self.repo = repo
        self.settings = settings
        self.index = index
        self.catalog = AttackCatalog.load(settings.knowledge_dir / "attack_catalog.json")
        self.mapper = MitreMapper(load_yaml_config("mitre_mapping.yaml", settings.config_dir), self.catalog)
        self.validator = EvidenceValidator(self.catalog)
        self.provider = provider or OfflineAnalyst()
        self.fallback = OfflineAnalyst()
        self.ml_available = ml_available

    def investigate(self, incident_id: str) -> Investigation:
        incident = self.repo.get_incident(incident_id)
        if incident is None:
            raise IncidentNotFound(incident_id)
        t0 = time.perf_counter()
        ctx = build_context(self.repo, incident, self.index, self.mapper, top_k=min(self.settings.rag_top_k, 5),
                            ml_available=self.ml_available)
        fallback_reason = None
        try:
            result: ProviderResult = self.provider.investigate(ctx)
        except ProviderError as exc:
            fallback_reason = f"{self.provider.name} failed: {exc}. Deterministic offline analysis used instead."
            log.warning(fallback_reason)
            result = self.fallback.investigate(ctx)
        except Exception as exc:  # noqa: BLE001 - never let a provider crash the investigation
            fallback_reason = (f"{self.provider.name} raised {type(exc).__name__}. "
                               f"Deterministic offline analysis used instead.")
            log.exception("provider failure")
            result = self.fallback.investigate(ctx)
        output, report = self.validator.validate(result.output, ctx)
        retrieved = [{"citation_id": k["chunk_id"], "title": k["title"], "url": k["url"], "publisher": k["publisher"],
                      "section": k.get("section"), "page": k.get("page"), "score": k.get("score"),
                      "source_type": k["source_type"], "query": k.get("query"), "text": k["text"]}
                     for k in ctx.knowledge]
        retrieved += [{"citation_id": k["chunk_id"], "title": k["title"], "url": k["url"], "excluded": True,
                       "reason": "instruction-like content detected; withheld from analysis",
                       "patterns": k.get("injection_patterns")} for k in ctx.excluded_knowledge]
        now = utcnow()
        inv = Investigation(
            investigation_id=make_id("inv", incident_id, now.isoformat()),
            incident_id=incident_id,
            provider=result.provider,
            model=result.model,
            prompt_version=PROMPT_VERSION,
            is_llm_generated=result.is_llm_generated,
            fallback_reason=fallback_reason,
            output=output,
            validation=report,
            retrieved_citations=retrieved,
            created_at=now,
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
        self.repo.save_investigation(inv)
        if incident.status == "open":
            incident.status = "investigating"
            incident.updated_at = now
            self.repo.update_incident(incident)
        return inv


def make_provider(settings: Settings) -> InvestigationProvider:
    if settings.llm_provider == "anthropic":
        from app.investigation.providers import AnthropicProvider

        return AnthropicProvider(settings.anthropic_model, settings.llm_effort, settings.llm_max_tokens,
                                 settings.llm_timeout_seconds)
    return OfflineAnalyst()
