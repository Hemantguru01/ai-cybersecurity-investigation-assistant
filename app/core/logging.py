"""Logging configuration. Never log secrets or full raw log records."""

from __future__ import annotations

import logging
import os


def configure_logging(level: str | None = None) -> None:
    lvl = (level or os.getenv("CIA_LOG_LEVEL", "INFO")).upper()
    logging.basicConfig(
        level=getattr(logging, lvl, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpx2", "httpcore", "huggingface_hub", "sentence_transformers", "urllib3", "filelock"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
