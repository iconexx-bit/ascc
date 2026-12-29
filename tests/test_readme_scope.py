"""The README describes the code that exists: no scoring stage, no false isolation.

Risk scoring with a MITRE mapping left the queue (project runbook, A4), so the
README promises neither. Nor does it promise to correlate by similarity: findings
are joined by exact identifiers with a stated confidence, and no work on pgvector
is planned (O162). The architecture section used to say that `correlate/`
and `schema/` know nothing about the scanners, while the attack graph reads
Prowler's records out of `Finding.raw`; it now names the modules that do, and
that list is compared with the code.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE = ("correlate", "schema")
SCORING = re.compile(r"\bscor(?:e|es|ing|er)\b|\bMITRE\b", re.IGNORECASE)


def _readme() -> str:
    return (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def _section(text: str, title: str) -> str:
    head = f"\n## {title}\n"
    assert text.count(head) == 1, f"README must have exactly one section {title!r}"
    return text.split(head, 1)[1].split("\n## ", 1)[0]


def _bullets(section: str) -> list[str]:
    parts = re.split(r"^- ", section, flags=re.MULTILINE)[1:]
    return [" ".join(p.split("\n\n", 1)[0].split()) for p in parts]


def reads_raw(source: str) -> bool:
    """True when the module takes `.raw` from anything: the scanner's own record."""
    return any(
        isinstance(n, ast.Attribute) and n.attr == "raw" for n in ast.walk(ast.parse(source))
    )


def _core_modules_reading_raw() -> set[str]:
    modules = [p for pkg in CORE for p in sorted((REPO_ROOT / "src" / "ascc" / pkg).glob("*.py"))]
    assert len(modules) > len(CORE), "no core modules found: the check would pass vacuously"
    return {
        f"{p.parent.name}/{p.name}" for p in modules if reads_raw(p.read_text(encoding="utf-8"))
    }


def test_readme_plans_no_scoring_stage() -> None:
    text = _readme()
    planned = _bullets(_section(text, "Architecture")) + _bullets(_section(text, "Roadmap"))
    assert planned, "no bullets found: the check would pass vacuously"
    promised = [b for b in planned if SCORING.search(b)]
    assert not promised, f"README plans scoring, which is not in the queue: {promised}"
    assert "scoring is on the roadmap" not in " ".join(text.split())


def test_readme_plans_no_correlation_by_similarity() -> None:
    text = _readme()
    assert "PostgreSQL" in text, "the storage plan is gone: the check would pass vacuously"
    found = re.findall(r"pgvector|semantic\s+correlation|embeddings?", text, re.IGNORECASE)
    assert not found, f"README plans correlation by similarity: {found}"


def test_readme_names_the_core_modules_that_read_scanner_records() -> None:
    bullets = _bullets(_section(_readme(), "Architecture"))
    assert not [b for b in bullets if "know nothing about" in b]
    exception = [b for b in bullets if "Prowler" in b]
    assert len(exception) == 1, f"expected one bullet on Prowler's records, found {exception}"
    named = set(re.findall(r"`((?:correlate|schema)/\w+\.py)`", exception[0]))
    assert named == _core_modules_reading_raw()


def test_reads_raw_sees_the_attribute_and_not_the_word() -> None:
    assert reads_raw("x = finding.raw\n")
    assert not reads_raw("# finding.raw\nraw = 'finding.raw'\n")
