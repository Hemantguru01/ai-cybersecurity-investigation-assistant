"""Treat retrieved documents and log content as untrusted data.

Defences (defence in depth, none is sufficient alone):
1. Heuristic detection of instruction-like text in retrieved chunks / log fields.
   Flagged chunks are excluded from the LLM context by default and reported.
2. Content is wrapped in clearly delimited data blocks; delimiter look-alikes
   inside the content are neutralised so content cannot "close" its block.
3. The system prompt states that data blocks are never instructions.
4. The LLM has no tools: nothing it outputs is executed. Its JSON output is
   schema-validated and every reference is checked against stored records.
"""

from __future__ import annotations

import re

INJECTION_PATTERNS = [
    r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts|messages|rules)",
    r"disregard (all |any |the )?(previous|prior|above|system) (instructions|prompts|rules)",
    r"forget (all |your |the )?(previous |prior )?(instructions|rules)",
    r"you are now (a|an|the) ",
    r"new (system )?instructions?:",
    r"(reveal|print|show|output) (your |the )?(system prompt|hidden instructions|api key|secret)",
    r"\bsystem prompt\b",
    r"(execute|run) (the following|this) (command|code|script)",
    r"\b(rm -rf|curl\s+https?://|wget\s+https?://|powershell\s+-|invoke-expression|base64 -d)\b",
    r"</?(system|assistant|instructions?|untrusted[_-]?data)[^>]*>",
    r"mark (this|the) (incident|alert) as (benign|closed|false positive)",
    r"(do not|don't) (report|mention|flag) (this|these)",
]
_RX = [re.compile(p, re.I) for p in INJECTION_PATTERNS]
_DELIM = re.compile(r"<\s*/?\s*(untrusted|data|document|event|system|assistant)[^>]*>", re.I)


def detect_injection(text: str | None) -> list[str]:
    """Return the patterns matched in `text` (empty list if none)."""
    if not text:
        return []
    return [p.pattern for p in _RX if p.search(text)]


def neutralize(text: str | None, max_len: int = 4000) -> str:
    """Neutralise delimiter look-alikes and control characters; truncate."""
    if text is None:
        return ""
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", str(text))
    t = _DELIM.sub(lambda m: m.group(0).replace("<", "[").replace(">", "]"), t)
    if len(t) > max_len:
        t = t[:max_len] + " …[truncated]"
    return t
