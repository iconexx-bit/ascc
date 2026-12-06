"""The AI-layer switch exists before any LLM code (CLAUDE.md, "AI layer", AI-2).

`ASCC_LLM` unset means off, the same as `ASCC_LLM=off`, and the SARIF is the
golden baseline byte for byte. `ASCC_LLM=on` loads the narrator; when it cannot
be loaded: exit 2 (USAGE), nothing written (operator decisions 2026-12-06, S-A
and D5: switching on what is not there is refused, not ignored). Any
other value, the empty string and other spellings included, is a configuration
error: exit 2, nothing written. The switch is read before any input file, so a
bad value never costs a run. This file is the CI gate that the contract asks
for from the first PR that adds LLM code.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN = {
    "leaky_data_lake": REPO_ROOT / "tests" / "data" / "leaky_data_lake.sarif.json",
    "leaky_data_lake_contained": REPO_ROOT
    / "tests"
    / "data"
    / "leaky_data_lake_contained.sarif.json",
}


def _run(
    inputs: Path, out: Path, llm: str | None, pythonpath: Path | None = None
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("ASCC_LLM", "PYTHONPATH")}
    if pythonpath is not None:
        env["PYTHONPATH"] = str(pythonpath)
    if llm is not None:
        env["ASCC_LLM"] = llm
    return subprocess.run(
        [sys.executable, "-m", "ascc", "correlate", "--input", str(inputs), "--output", str(out)],
        cwd=REPO_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("fixture", sorted(GOLDEN))
@pytest.mark.parametrize("llm", [None, "off"])
def test_off_and_unset_write_the_golden_bytes(
    fixture: str, llm: str | None, tmp_path: Path
) -> None:
    out = tmp_path / "out.sarif.json"
    proc = _run(REPO_ROOT / "fixtures" / fixture, out, llm)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert out.read_bytes() == GOLDEN[fixture].read_bytes()


def test_on_is_refused_when_the_narrator_cannot_be_loaded(tmp_path: Path) -> None:
    # A narrator whose dependency is missing: the shape of an install without the extra.
    pkg = tmp_path / "path" / "ascc_narrator"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("raise ImportError('No module named httpx')\n")
    out = tmp_path / "out.sarif.json"
    proc = _run(REPO_ROOT / "fixtures" / "leaky_data_lake", out, "on", pkg.parent)
    assert proc.returncode == 2
    assert "the narrator (ascc_narrator) could not be loaded" in proc.stderr
    assert not out.exists()


@pytest.mark.parametrize(
    "llm",
    ["maybe", "ON", "Off", "", "1", "on "],
    ids=["maybe", "ON", "Off", "empty", "1", "on-space"],
)
def test_any_other_value_is_a_configuration_error(llm: str, tmp_path: Path) -> None:
    out = tmp_path / "out.sarif.json"
    proc = _run(REPO_ROOT / "fixtures" / "leaky_data_lake", out, llm)
    assert proc.returncode == 2
    assert "ASCC_LLM must be 'on' or 'off'" in proc.stderr
    assert not out.exists()


def test_the_switch_is_read_before_any_input(tmp_path: Path) -> None:
    # An empty input directory alone ends with NO_INPUT (3); a bad switch wins.
    empty = tmp_path / "in"
    empty.mkdir()
    out = tmp_path / "out.sarif.json"
    assert _run(empty, out, None).returncode == 3
    assert _run(empty, out, "maybe").returncode == 2


def test_contract_is_written_down() -> None:
    text = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    assert "The `ASCC_LLM` switch is implemented" in text
