"""Trivy omits an empty Title or Severity; the finding is kept.

In Trivy's JSON both fields are `omitempty` (trivy-db `pkg/types/types.go`,
trivy v0.76.1 `pkg/types/misconfiguration.go`): an advisory without a title
has no `Title` key at all. Before this, one such entry stopped TrivyParser with
KeyError, so the run exited 70 and every other finding was lost with it. The
title now falls back to the rule ID, and a missing severity is UNKNOWN like any
severity the scanner did not give. An entry without an ID stays a format error:
there is nothing to report it as.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ascc.ingest.trivy import TrivyParser
from ascc.schema.taxonomy import Severity

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "fixtures" / "leaky_data_lake"
EXIT_INTERNAL = 70  # ExitCode.INTERNAL, pinned as a number: shell-facing contract
CVE = "CVE-2021-44228"
MISCONFIG = "AWS-0107"


def _entries(data: dict) -> list[dict]:
    return [
        entry
        for result in data["Results"]
        for kind in ("Vulnerabilities", "Misconfigurations")
        for entry in result.get(kind, [])
    ]


def _write_without(path: Path, rule_id: str, *fields: str) -> Path:
    data = json.loads((FIXTURE / "trivy.json").read_text(encoding="utf-8"))
    hits = [e for e in _entries(data) if rule_id in (e.get("VulnerabilityID"), e.get("ID"))]
    assert len(hits) == 1
    for field in fields:
        del hits[0][field]
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, "-m", "ascc", "correlate", *args]
    return subprocess.run(cmd, check=False, cwd=REPO_ROOT, capture_output=True, text=True)


@pytest.mark.parametrize("rule_id", [CVE, MISCONFIG])
def test_missing_title_falls_back_to_the_rule_id(tmp_path: Path, rule_id: str) -> None:
    before = {f.rule_id: f for f in TrivyParser().parse(FIXTURE / "trivy.json").findings}
    path = _write_without(tmp_path / "trivy.json", rule_id, "Title")
    after = {f.rule_id: f for f in TrivyParser().parse(path).findings}
    assert after.keys() == before.keys()
    assert after[rule_id].title == rule_id
    assert after[rule_id].dedup_key == before[rule_id].dedup_key
    assert all(after[r].title == before[r].title for r in before if r != rule_id)


@pytest.mark.parametrize("rule_id", [CVE, MISCONFIG])
def test_missing_severity_is_unknown(tmp_path: Path, rule_id: str) -> None:
    path = _write_without(tmp_path / "trivy.json", rule_id, "Severity")
    severities = {f.rule_id: f.severity for f in TrivyParser().parse(path).findings}
    severity = severities.pop(rule_id)
    assert severity is Severity.UNKNOWN
    assert Severity.UNKNOWN not in severities.values()


def test_cli_keeps_every_finding_and_the_chain(tmp_path: Path) -> None:
    inputs = tmp_path / "in"
    shutil.copytree(FIXTURE, inputs)
    _write_without(inputs / "trivy.json", CVE, "Title", "Severity")
    results = {}
    for name, source in (("full", FIXTURE), ("partial", inputs)):
        output = tmp_path / f"{name}.sarif.json"
        proc = _run("--input", str(source), "--output", str(output))
        assert output.is_file(), f"rc={proc.returncode}\n{proc.stderr}"
        run = json.loads(output.read_text(encoding="utf-8"))["runs"][0]
        results[name] = run
    full, partial = results["full"], results["partial"]
    assert [r["ruleId"] for r in partial["results"]].count(f"trivy/{CVE}") == 1
    assert len(partial["results"]) == len(full["results"])
    changed = next(r for r in partial["results"] if r["ruleId"] == f"trivy/{CVE}")
    assert changed["message"]["text"] == CVE
    assert changed["level"] == "warning"
    assert partial["properties"]["graph_stats"] == full["properties"]["graph_stats"]


def test_vulnerability_without_an_id_is_still_a_format_error(tmp_path: Path) -> None:
    inputs = tmp_path / "in"
    inputs.mkdir()
    _write_without(inputs / "trivy.json", CVE, "VulnerabilityID")
    proc = _run("--input", str(inputs))
    assert proc.returncode == EXIT_INTERNAL, f"rc={proc.returncode}\n{proc.stderr}"
    assert "trivy" in proc.stderr


def test_contract_is_written_down() -> None:
    text = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    assert "Trivy omits an empty `Title` or `Severity`" in text
