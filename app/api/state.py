"""Application state container (repository, services, lazily loaded knowledge index)."""

from __future__ import annotations

import threading

from app.core.config import Settings
from app.core.logging import get_logger
from app.core.pipeline import Pipeline
from app.database.repository import Repository
from app.ingestion.service import IngestionService
from app.investigation.service import InvestigationService, make_provider
from app.rag.embeddings import make_embedder
from app.rag.index import KnowledgeIndex

log = get_logger(__name__)


class AppState:
    def __init__(self, settings: Settings, index: KnowledgeIndex | None = None, provider=None,
                 load_index: bool = True):
        settings.ensure_dirs()
        self.settings = settings
        self.repo = Repository(settings.database_path)
        self.ingestion = IngestionService(self.repo, settings)
        self.pipeline = Pipeline(self.repo, settings)
        self._index = index
        self._index_error: str | None = None
        self._index_loaded = index is not None
        self._load_index = load_index
        self._lock = threading.Lock()
        self._provider = provider
        self._investigations: InvestigationService | None = None

    # ------------------------------------------------------------------ index
    @property
    def index(self) -> KnowledgeIndex | None:
        if not self._index_loaded and self._load_index:
            with self._lock:
                if not self._index_loaded:
                    self._index_loaded = True
                    d = self.settings.index_dir
                    if not KnowledgeIndex.exists(d):
                        self._index_error = (f"Knowledge index not found in {d}. Run scripts/fetch_knowledge.py and "
                                             f"scripts/build_knowledge_index.py")
                        log.warning(self._index_error)
                    else:
                        try:
                            idx = KnowledgeIndex.load(d)
                            backend = "hashing" if idx.manifest["embedder"].startswith("hashing") else \
                                "sentence-transformers"
                            model = idx.manifest["embedder"].split(":", 1)[1] if backend != "hashing" else ""
                            idx.embedder = make_embedder(backend, model or self.settings.embedding_model)
                            self._index = idx
                        except Exception as exc:  # noqa: BLE001
                            self._index_error = f"Failed to load knowledge index: {type(exc).__name__}: {exc}"
                            log.exception("index load failed")
        return self._index

    @property
    def index_error(self) -> str | None:
        return self._index_error

    @property
    def investigations(self) -> InvestigationService:
        if self._investigations is None:
            provider = self._provider or make_provider(self.settings)
            self._investigations = InvestigationService(
                self.repo, self.settings, self.index, provider, ml_available=self.pipeline.model() is not None)
        return self._investigations
