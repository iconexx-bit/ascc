"""Public docs are English and the fixture README says what the code shows.

The repository is English-language. Tracked markdown files a visitor reads (top
level, .github/, docs/, fixtures/, sandbox/) carry no Cyrillic; CLAUDE.md is the agent's
working contract and is exempt, and git-ignored local files are not public. The Leaky Data Lake fixture README must say that the
fixture is synthetic (its field layout is pinned to real output by
tests/test_fixture_layout.py), carry the same funnel line as the README demo (which tests/test_readme_demo.py pins to
the code), and count findings per scanner as the fixture files do. SECURITY.md
must not claim that the project has no releases.

RUNBOOK.md described an earlier prototype that is not this code and was
removed: public markdown may not name that prototype's components again, every
relative link in public markdown resolves, and every plain path the agent
settings (.claude/settings.json) allow to Read or Edit exists.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "fixtures" / "leaky_data_lake"
EXEMPT = {"CLAUDE.md"}
CYRILLIC = re.compile(r"[\u0400-\u04FF]")
FUNNEL = re.compile(
    r"\*\*\d+ findings → \d+ resource keys → \d+ graph nodes → \d+ chain of \d+ hops\.\*\*"
)


def _flat(text: str) -> str:
    return " ".join(text.split())


def public_markdown() -> list[Path]:
    # Tracked files only: what a visitor sees is what git publishes. Local,
    # git-ignored working files (agent task specs: task-*.md, tasks/) are not
    # public and stay out of the check.
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split("\0")
    return [REPO_ROOT / rel for rel in sorted(name for name in listed if name) if _public(rel)]


def _public(rel: str) -> bool:
    if "/" not in rel:
        return rel not in EXEMPT
    return rel.split("/", 1)[0] in (".github", "docs", "fixtures", "sandbox")


def test_public_markdown_is_english() -> None:
    offenders = [
        str(p.relative_to(REPO_ROOT))
        for p in public_markdown()
        if CYRILLIC.search(p.read_text(encoding="utf-8"))
    ]
    assert not offenders, f"Cyrillic text in public markdown: {offenders}"


def test_fixture_readme_says_it_is_synthetic() -> None:
    text = _flat((FIXTURE / "README.md").read_text(encoding="utf-8"))
    assert "synthetic" in text


def _parsers_that_stop_on_real_output() -> set[str]:
    from ascc.ingest.checkov import CheckovParser
    from ascc.ingest.prowler import ProwlerParser
    from ascc.ingest.trivy import TrivyParser

    real = REPO_ROOT / "fixtures" / "leaky_data_lake_real"
    stopped: set[str] = set()
    for name, parser, label in (
        ("checkov.json", CheckovParser, "Checkov"),
        ("prowler.json", ProwlerParser, "Prowler"),
        ("trivy-config.json", TrivyParser, "Trivy"),
        ("trivy-rootfs.json", TrivyParser, "Trivy"),
    ):
        try:
            parser().parse(real / name)
        except Exception:  # noqa: BLE001 — any failure counts as "stops"
            stopped.add(label)
    return stopped


def test_fixture_readme_names_the_parsers_that_stop_on_real_output() -> None:
    text = _flat((FIXTURE / "README.md").read_text(encoding="utf-8"))
    match = re.search(r"Parsers that still stop on real output: ([A-Za-z, ]+)\.", text)
    assert match, "README must say which parsers still stop on real output"
    named = {p.strip() for p in match.group(1).split(",")} - {"none"}
    assert named == _parsers_that_stop_on_real_output()


def test_fixture_readme_funnel_matches_the_readme_demo() -> None:
    demo = FUNNEL.findall((REPO_ROOT / "README.md").read_text(encoding="utf-8"))
    fixture = FUNNEL.findall((FIXTURE / "README.md").read_text(encoding="utf-8"))
    assert len(demo) == 1, f"README.md: expected one funnel line, found {demo}"
    assert fixture == demo


def _counts() -> dict[str, int]:
    trivy = json.loads((FIXTURE / "trivy.json").read_text(encoding="utf-8"))
    prowler = json.loads((FIXTURE / "prowler.json").read_text(encoding="utf-8"))
    checkov = json.loads((FIXTURE / "checkov.json").read_text(encoding="utf-8"))
    checkov_runs = checkov if isinstance(checkov, list) else [checkov]
    return {
        "Trivy": sum(
            len(r.get("Vulnerabilities") or []) + len(r.get("Misconfigurations") or [])
            for r in trivy["Results"]
        ),
        "Prowler": len(prowler),
        "Checkov": sum(len(run["results"]["failed_checks"]) for run in checkov_runs),
    }


def test_fixture_readme_counts_findings_as_the_fixture_does() -> None:
    counts = _counts()
    line = (
        f"{sum(counts.values())} findings: "
        + ", ".join(f"{name} {n}" for name, n in counts.items())
        + "."
    )
    text = _flat((FIXTURE / "README.md").read_text(encoding="utf-8"))
    assert line in text, f"fixture README must carry: {line!r}"
    stated = re.findall(r"\b(Trivy|Prowler|Checkov) (\d+)\b", text)
    wrong = [(name, int(n)) for name, n in stated if int(n) != counts[name]]
    assert not wrong, f"per-scanner counts differ from the fixture files {counts}: {wrong}"


def test_security_policy_names_the_supported_release() -> None:
    text = _flat((REPO_ROOT / ".github" / "SECURITY.md").read_text(encoding="utf-8"))
    assert "only the latest release is supported" in text
    assert "does not use release versioning" not in text


# Components of the earlier prototype that RUNBOOK.md described: a stdlib-only
# ascc_core.py with test_ascc.py, rules ASCC-CHAIN-001..003 and ASCC-CORR-010, a
# ResourceGraph. None of them is this code. tests/data/synthetic.sarif.json keeps
# the old rule ids as legacy test data and is not markdown.
ABSENT_COMPONENTS = (
    "ascc_core.py",
    "test_ascc.py",
    "ResourceGraph",
    "ASCC-CHAIN-",
    "ASCC-CORR-010",
)
LINK = re.compile(r"\]\(([^)\s]+)\)")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:")


def test_public_markdown_names_no_component_the_code_lacks() -> None:
    offenders = [
        f"{p.relative_to(REPO_ROOT)}: {name}"
        for p in public_markdown()
        for name in ABSENT_COMPONENTS
        if name in p.read_text(encoding="utf-8")
    ]
    assert not offenders, f"public markdown names components the code lacks: {offenders}"


def test_public_markdown_relative_links_resolve() -> None:
    broken = []
    for p in public_markdown():
        for target in LINK.findall(p.read_text(encoding="utf-8")):
            if SCHEME.match(target) or target.startswith("#"):
                continue
            if not (p.parent / target.split("#", 1)[0]).exists():
                broken.append(f"{p.relative_to(REPO_ROOT)} -> {target}")
    assert not broken, f"relative links to missing files: {broken}"


def test_agent_settings_allow_only_existing_plain_paths() -> None:
    path = REPO_ROOT / ".claude" / "settings.json"
    settings = json.loads(path.read_text(encoding="utf-8"))
    missing = []
    for rule in settings["permissions"]["allow"]:
        match = re.fullmatch(r"(?:Read|Edit)\(\./([^*]+)\)", rule)
        if match and not (REPO_ROOT / match.group(1)).exists():
            missing.append(rule)
    assert not missing, f"agent settings allow paths that do not exist: {missing}"
