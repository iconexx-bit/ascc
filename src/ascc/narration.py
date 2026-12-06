"""AI layer, core side (CLAUDE.md, "AI layer (A3-AI)").

The narrator is a separate package (`ascc_narrator`, AI-9) that core never
imports by name: it is loaded here, by string, and only on `ASCC_LLM=on`.
It is offered deep copies of the SARIF results on chain nodes and returns a
mapping from a result's fingerprint to text. Whatever comes back is treated as
written by an attacker (vector A): core keeps only `str` texts for results it
offered, passes each through the deterministic filter of AI-5 and writes the
survivors to `results[].message.markdown` and nowhere else (AI-1). A narrator
that raises or returns something other than a mapping changes nothing: every
result keeps its deterministic `message.text`.
"""

from __future__ import annotations

import copy
import importlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ascc.export.sarif import FINGERPRINT_VERSION

NARRATOR_MODULE = "ascc_narrator"
MAX_MARKDOWN_CHARS = 1000

# AI-5: no URLs (an email address autolinks, so it counts), no Markdown links
# or images, no HTML. Conservative on purpose: a dropped text costs a sentence,
# a rendered link costs a click on an attacker's URL.
_BLOCKED = (
    re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://"),  # any scheme URL
    re.compile(r"(?i)\bwww\."),  # GFM autolinks www.
    re.compile(r"(?i)\bmailto:"),
    re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+"),  # email address
    re.compile(r"!\["),  # image
    re.compile(r"\]\s*[(\[]"),  # inline or reference link
    re.compile(r"(?m)^\s*\[[^\]\n]*\]:"),  # link reference definition
    re.compile(r"<[A-Za-z/!?]"),  # HTML tag, closing tag, comment, doctype, PI
)

Narrate = Callable[[list[dict[str, Any]]], object]


class NarratorUnavailable(Exception):
    """`ASCC_LLM=on` but the narrator cannot be loaded (exit 2, USAGE)."""


@dataclass(frozen=True)
class NarrationReport:
    offered: int
    written: int
    dropped: int
    failed: bool
    error: str = ""


def load_narrator() -> Narrate:
    """Import the narrator by name. Any failure is NarratorUnavailable: a
    missing package, a missing dependency of it, or a broken module."""
    try:
        module = importlib.import_module(NARRATOR_MODULE)
    except Exception as exc:  # noqa: BLE001 — boundary: any import failure means "not available"
        raise NarratorUnavailable(f"{type(exc).__name__}: {exc}") from None
    narrate = getattr(module, "narrate", None)
    if not callable(narrate):
        raise NarratorUnavailable(f"{NARRATOR_MODULE} has no callable narrate()")
    return narrate


def filter_markdown(text: object) -> str | None:
    """AI-5. The text itself or None (dropped whole). Only an exact `str`:
    a subclass could lie to the checks below."""
    if type(text) is not str or not text.strip():
        return None
    if len(text) > MAX_MARKDOWN_CHARS:
        return None
    if any(pattern.search(text) for pattern in _BLOCKED):
        return None
    return text


def _chain_results(doc: dict[str, Any]) -> list[dict[str, Any]]:
    results = doc["runs"][0]["results"]
    return [r for r in results if r.get("properties", {}).get("chain_ids")]


def narrate_sarif(doc: dict[str, Any], narrate: Narrate) -> NarrationReport:
    """Ask the narrator about the results on chain nodes; write what passes."""
    offered = _chain_results(doc)
    by_fingerprint: dict[str, list[dict[str, Any]]] = {}
    for result in offered:
        by_fingerprint.setdefault(result["partialFingerprints"][FINGERPRINT_VERSION], []).append(
            result
        )
    if not offered:
        return NarrationReport(offered=0, written=0, dropped=0, failed=False)
    try:
        texts = narrate(copy.deepcopy(offered))
        if not isinstance(texts, Mapping):
            raise TypeError(f"narrator returned {type(texts).__name__}, not a mapping")
        items = list(texts.items())
    except Exception as exc:  # noqa: BLE001 — a failing narrator changes nothing (contract AI-9)
        return NarrationReport(
            offered=len(offered),
            written=0,
            dropped=0,
            failed=True,
            error=f"{type(exc).__name__}: {exc}",
        )
    accepted: dict[str, str] = {}
    dropped = 0
    for key, text in items:
        if type(key) is not str or key not in by_fingerprint:
            continue  # not offered: ignored, not counted
        clean = filter_markdown(text)
        if clean is None:
            dropped += 1
            accepted.pop(key, None)
            continue
        accepted[key] = clean
    written = 0
    for key, clean in accepted.items():
        for result in by_fingerprint[key]:
            result["message"]["markdown"] = clean
            written += 1
    return NarrationReport(offered=len(offered), written=written, dropped=dropped, failed=False)
