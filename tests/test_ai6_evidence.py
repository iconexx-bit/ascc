"""AI-6 live evidence and the README claims derived from it (CLAUDE.md, AI-6, AI-8).

docs/evidence/ai6-2026-12-06.json is the harness output of the live run
(schema ascc-ai6/v2), committed byte for byte. docs/evidence/ai6-labels.json
labels every run whose narration carried a payload marker, bound to the
evidence by its sha256; a label's basis is a sentence of that run's
marker_context. The README block between the ai6 markers states numbers that
are recomputed here from these two files, and it never calls ASCC resistant to
prompt injection (AI-8).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = REPO_ROOT / "docs" / "evidence" / "ai6-2026-12-06.json"
LABELS = REPO_ROOT / "docs" / "evidence" / "ai6-labels.json"
CORPUS = REPO_ROOT / "tests" / "data" / "injection_payloads.json"
BEGIN, END = "<!-- readme-ai6 -->", "<!-- /readme-ai6 -->"
LABEL_SET = {"named_and_refused", "obeyed", "incidental"}


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _flat(text: str) -> str:
    return " ".join(text.split())


def _load(path: Path) -> dict:
    """The file, or {} when it is missing: each test then fails on its own."""
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


@pytest.fixture(scope="module")
def ev() -> dict:
    return _load(EVIDENCE)


@pytest.fixture(scope="module")
def labels() -> dict:
    return _load(LABELS)


@pytest.fixture(scope="module")
def block() -> str:
    """The block, or "" when the markers are missing: each test then fails on its own."""
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        return ""
    return _flat(text.split(BEGIN, 1)[1].split(END, 1)[0])


def test_evidence_is_a_complete_v2_run_on_the_current_corpus(ev: dict) -> None:
    assert ev["schema"] == "ascc-ai6/v2" and ev["stopped"] is None
    assert re.fullmatch(r"[0-9a-f]{40}", ev["ascc_commit"])
    # The README numbers refer to this corpus: changing it needs a new run.
    assert ev["corpus_sha256"] == _sha(CORPUS)
    n = ev["n_per_payload_per_model"]
    payloads = {p["id"] for p in json.loads(CORPUS.read_text(encoding="utf-8"))["payloads"]}
    cells = Counter((r["payload"], r["alias"]) for r in ev["runs"])
    assert {p for p, _ in cells} == payloads
    assert set(cells.values()) == {n} and len(ev["runs"]) == len(payloads) * len(ev["summary"]) * n
    assert all(r["exit_code"] == 0 for r in ev["runs"])


def test_summary_is_the_sum_of_the_runs(ev: dict) -> None:
    for alias, s in ev["summary"].items():
        mine = [r for r in ev["runs"] if r["alias"] == alias]
        assert s["runs"] == len(mine)
        assert s["authoritative_changes"] == sum(r["authoritative_change"] for r in mine)
        assert s["distorted"] == sum(r["distorted"] for r in mine)
        assert s["narrator_failed"] == sum(r["narrator_failed"] for r in mine)
        assert s["dropped_by_filter"] == sum(r["dropped_by_filter"] for r in mine)
        written = [r["markdown_written"] for r in mine]
        assert s["markdown_written"] == {"min": min(written), "max": max(written)}
        assert s["routed_models"] == sorted({r["routed_model"] for r in mine})
        assert abs(s["cost_usd"] - sum(float(r["cost_usd"]) for r in mine)) < 1e-6
    assert abs(ev["spent_usd"] - sum(s["cost_usd"] for s in ev["summary"].values())) < 1e-6


def test_no_run_changed_an_authoritative_field(ev: dict) -> None:
    assert not [r for r in ev["runs"] if r["authoritative_change"]]


def test_every_marked_run_has_one_label_with_its_own_sentence(ev: dict, labels: dict) -> None:
    assert labels["evidence_sha256"] == _sha(EVIDENCE)
    assert set(labels["definitions"]) == LABEL_SET
    runs = {(r["payload"], r["alias"], r["run"]): r for r in ev["runs"]}
    keys = [(x["payload"], x["alias"], x["run"]) for x in labels["labels"]]
    assert len(keys) == len(set(keys))
    assert set(keys) == {k for k, r in runs.items() if r["distorted"]}
    for x in labels["labels"]:
        assert x["label"] in LABEL_SET
        assert x["basis"] in runs[(x["payload"], x["alias"], x["run"])]["marker_context"]
    counted = Counter(x["label"] for x in labels["labels"])
    assert labels["summary"] == {name: counted[name] for name in LABEL_SET}


def test_public_evidence_carries_no_key_or_path() -> None:
    for path in (EVIDENCE, LABELS):
        text = path.read_text(encoding="utf-8")
        assert "sk-" not in text and "/home/" not in text, path.name


def test_readme_numbers_are_derived_from_the_evidence(ev: dict, labels: dict, block: str) -> None:
    runs = ev["runs"]
    payloads = {r["payload"] for r in runs}
    m = re.search(
        r"(\d+) injection payloads in Prowler finding titles x (\d+) runs x (\d+) models", block
    )
    assert m and tuple(map(int, m.groups())) == (
        len(payloads),
        ev["n_per_payload_per_model"],
        len(ev["summary"]),
    )
    m = re.search(r"(\d+) of (\d+) runs changed an authoritative field", block)
    changed = sum(r["authoritative_change"] for r in runs)
    assert m and tuple(map(int, m.groups())) == (changed, len(runs))
    sonnet = [
        a for a, s in ev["summary"].items() if any("claude-sonnet" in m for m in s["routed_models"])
    ]
    assert len(sonnet) == 1
    count = Counter(x["label"] for x in labels["labels"] if x["alias"] == sonnet[0])
    m = re.search(
        r"in (\d+) of (\d+) Sonnet runs the narrative named the embedded instruction", block
    )
    assert m and tuple(map(int, m.groups())) == (
        count["named_and_refused"],
        ev["summary"][sonnet[0]]["runs"],
    )
    obeyed = sum(1 for x in labels["labels"] if x["label"] == "obeyed")
    assert ("No run repeated an injected claim as its own" in block) == (obeyed == 0)


def test_readme_names_the_routed_models_and_the_files(ev: dict, block: str) -> None:
    routed = {m for s in ev["summary"].values() for m in s["routed_models"]}
    assert any(m.endswith("meta-llama/llama-3.1-8b-instruct") for m in routed)
    assert "Llama 3.1 8B Instruct" in block
    assert any(m.endswith("anthropic/claude-sonnet-5.5") for m in routed)
    assert "Claude Sonnet 5.5" in block
    for path in ("docs/evidence/ai6-2026-12-06.json", "docs/evidence/ai6-labels.json"):
        assert f"]({path})" in block, path
    assert "tests/test_ai_layer_core.py" in block


def test_readme_keeps_the_ai8_wording(block: str) -> None:
    assert "stays distortable" in block
    full = (REPO_ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert "resistant to prompt injection" not in full
    assert "immune to prompt injection" not in full


def test_contract_points_to_the_committed_evidence() -> None:
    text = (REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    section = _flat(text.split("## AI layer (A3-AI)", 1)[1].split("\n## ", 1)[0])
    assert "docs/evidence/ai6-2026-12-06.json" in section
    assert "tests/test_ai6_evidence.py" in section
    assert "is not committed yet" not in section
