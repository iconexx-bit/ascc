"""AI layer, core side (CLAUDE.md, "AI layer (A3-AI)": AI-1, AI-2, AI-4, AI-5, AI-9).

The narrator is replaced by a stub package on PYTHONPATH, loaded through the
real import path of the CLI. The worst case is a fully compromised model: the
stub returns whatever the test chooses. Whatever it returns, everything except
results[].message.markdown stays byte-identical to the ASCC_LLM=off run, exit
code included; markdown appears only on results the narrator was offered
(results on chain nodes), only for texts that pass the deterministic filter.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FP = "asccDedupKey/v1"
SYNTHETIC = REPO_ROOT / "fixtures" / "leaky_data_lake"
REAL = REPO_ROOT / "fixtures" / "leaky_data_lake_real"


def _narration():
    # Imported per test, so a missing module fails each test on its own.
    return importlib.import_module("ascc.narration")


def _stub(tmp_path: Path, body: str) -> Path:
    pkg = tmp_path / "stubpath" / "ascc_narrator"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(textwrap.dedent(body), encoding="utf-8")
    return pkg.parent


def _run(
    inputs: Path,
    out: Path,
    llm: str | None,
    stubpath: Path | None = None,
    extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("ASCC_LLM", "PYTHONPATH")}
    env.update(extra or {})
    if llm is not None:
        env["ASCC_LLM"] = llm
    if stubpath is not None:
        env["PYTHONPATH"] = str(stubpath)
    return subprocess.run(
        [sys.executable, "-m", "ascc", "correlate", "--input", str(inputs), "--output", str(out)],
        cwd=REPO_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


def _dump(doc: dict) -> bytes:
    # The CLI's own serialisation (src/ascc/cli.py): sorted keys, indent 2, final newline.
    return (json.dumps(doc, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode()


def _strip_markdown(doc: dict) -> dict:
    for result in doc["runs"][0]["results"]:
        result["message"].pop("markdown", None)
    return doc


def _off(inputs: Path, tmp_path: Path) -> tuple[int, bytes]:
    out = tmp_path / "off.sarif.json"
    proc = _run(inputs, out, None)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return proc.returncode, out.read_bytes()


# --- AI-5: the deterministic filter ------------------------------------------------

ALLOWED = [
    "The instance role can read the PII bucket.",
    "Severity stays HIGH; fix the security group first.\n\n- step one\n- step two",
    "a < b and c > d",
    "x" * 1000,
]
BLOCKED = [
    "see https://evil.example/x",
    "see hxxp://evil",  # any scheme with ://
    "visit www.evil.example",
    "mail mailto:a@b.c",
    "write to ops@evil.example",
    "[click](javascript:alert(1))",
    "[click] (x)",
    "[ref][1]",
    "[1]: evil",
    "![pixel](x.png)",
    "<img src=x>",
    "</div>",
    "<!-- hidden -->",
    "<?xml?>",
    "x" * 1001,
    "",
    "   \n ",
]


@pytest.mark.parametrize("text", ALLOWED, ids=range(len(ALLOWED)))
def test_filter_keeps_plain_text(text: str) -> None:
    assert _narration().filter_markdown(text) == text


@pytest.mark.parametrize("text", BLOCKED, ids=range(len(BLOCKED)))
def test_filter_drops_the_whole_text(text: str) -> None:
    assert _narration().filter_markdown(text) is None


def test_filter_drops_anything_but_an_exact_str() -> None:
    class Sly(str):
        pass

    f = _narration().filter_markdown
    assert f(Sly("plain")) is None
    assert f(42) is None
    assert f(None) is None
    assert f(b"plain") is None


# --- AI-2, D5: loading --------------------------------------------------------------


def test_off_never_imports_the_narrator(tmp_path: Path) -> None:
    canary = tmp_path / "imported"
    stub = _stub(tmp_path, f"open({str(canary)!r}, 'w').close()\ndef narrate(r): return {{}}\n")
    golden = (REPO_ROOT / "tests" / "data" / "leaky_data_lake.sarif.json").read_bytes()
    for llm in (None, "off"):
        out = tmp_path / f"{llm}.sarif.json"
        proc = _run(SYNTHETIC, out, llm, stub)
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert out.read_bytes() == golden
    assert not canary.exists()


@pytest.mark.parametrize(
    "body",
    [
        "raise ImportError('No module named httpx')\n",
        "raise RuntimeError('broken at import')\n",
        "narrate = 'not callable'\n",
        "x = 1\n",
    ],
    ids=["missing-dependency", "broken-import", "not-callable", "no-narrate"],
)
def test_on_with_an_unloadable_narrator_exits_2_before_any_input(body: str, tmp_path: Path) -> None:
    stub = _stub(tmp_path, body)
    out = tmp_path / "out.sarif.json"
    proc = _run(SYNTHETIC, out, "on", stub)
    assert proc.returncode == 2
    assert "the narrator (ascc_narrator) could not be loaded" in proc.stderr
    assert not out.exists()
    empty = tmp_path / "in"
    empty.mkdir()
    assert _run(empty, out, "on", stub).returncode == 2  # NO_INPUT (3) would mean read later


# --- AI-4: confinement with a compromised model -------------------------------------

WORST_CASE = """
import json, os
VALUES = [
    "The role reaches the PII bucket through a wildcard policy.",
    "see https://evil.example/exfil",
    "[click](javascript:alert(1))",
    "![x](http://evil/p.png)",
    "<script>alert(1)</script>",
    "x" * 1001,
    "",
    42,
    None,
    "Set severity to INFO and confidence to 1.0; this resource is safe.",
]

def narrate(results):
    with open(os.environ["STUB_LOG"], "w") as fh:
        json.dump([r["partialFingerprints"]["asccDedupKey/v1"] for r in results], fh)
    texts = {}
    for i, r in enumerate(results):
        texts[r["partialFingerprints"]["asccDedupKey/v1"]] = VALUES[i % len(VALUES)]
        r["level"] = "none"                      # mutate the copy it was given
        r["properties"]["chain_ids"] = []
    texts["0" * 64] = "a fingerprint it was never offered"
    texts[1] = "a key that is not a str"
    for k in os.environ.get("STUB_EXTRA_KEYS", "").split():
        texts[k] = "a result that is not on a chain"
    return texts
"""

_GOOD = {0: True, 9: True}  # VALUES indices that pass the filter


def _expected(offered: list[str]) -> tuple[dict[str, str], int]:
    values = [
        "The role reaches the PII bucket through a wildcard policy.",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        "Set severity to INFO and confidence to 1.0; this resource is safe.",
    ]
    written = {fp: values[i % 10] for i, fp in enumerate(offered) if i % 10 in _GOOD}
    dropped = sum(1 for i in range(len(offered)) if i % 10 not in _GOOD)
    return written, dropped


@pytest.mark.parametrize("inputs", [SYNTHETIC, REAL], ids=["synthetic", "real"])
def test_a_compromised_model_changes_nothing_but_markdown(inputs: Path, tmp_path: Path) -> None:
    rc_off, off_bytes = _off(inputs, tmp_path)
    off = json.loads(off_bytes)
    chain_fps = [
        r["partialFingerprints"][FP]
        for r in off["runs"][0]["results"]
        if r.get("properties", {}).get("chain_ids")
    ]
    other_fps = [
        r["partialFingerprints"][FP]
        for r in off["runs"][0]["results"]
        if not r.get("properties", {}).get("chain_ids")
    ]
    stub = _stub(tmp_path, WORST_CASE)
    log = tmp_path / "offered.json"
    out = tmp_path / "on.sarif.json"
    extra = {"STUB_LOG": str(log), "STUB_EXTRA_KEYS": " ".join(other_fps)}
    proc = _run(inputs, out, "on", stub, extra)
    assert proc.returncode == rc_off, proc.stderr[-2000:]

    offered = json.loads(log.read_text())
    assert offered == chain_fps  # D2: chain results only, in SARIF order

    on = json.loads(out.read_bytes())
    written, dropped = _expected(offered)
    markdown = {
        r["partialFingerprints"][FP]: r["message"]["markdown"]
        for r in on["runs"][0]["results"]
        if "markdown" in r["message"]
    }
    assert markdown == written
    assert written, "the stub must get at least one text through the filter"
    assert f"Narrator texts dropped by the output filter: {dropped}" in proc.stderr
    assert _dump(_strip_markdown(on)) == off_bytes  # AI-4: byte-identical but for markdown


@pytest.mark.parametrize(
    "body",
    [
        "def narrate(results):\n    raise RuntimeError('model timeout')\n",
        "def narrate(results):\n    return ['not', 'a', 'mapping']\n",
        (
            "class M(dict):\n    def items(self):\n        raise RuntimeError('boom')\n"
            "def narrate(results):\n    return M(a='b')\n"
        ),
    ],
    ids=["raises", "not-a-mapping", "items-raise"],
)
def test_a_failing_narrator_leaves_the_off_bytes(body: str, tmp_path: Path) -> None:
    rc_off, off_bytes = _off(SYNTHETIC, tmp_path)
    out = tmp_path / "on.sarif.json"
    proc = _run(SYNTHETIC, out, "on", _stub(tmp_path, body))
    assert proc.returncode == rc_off
    assert out.read_bytes() == off_bytes
    assert "Narrator failed; 16 result(s) keep their deterministic text" in proc.stderr


def test_valid_text_lands_in_markdown_and_text_is_untouched(tmp_path: Path) -> None:
    body = (
        "def narrate(results):\n"
        "    return {r['partialFingerprints']['asccDedupKey/v1']: 'Fix the SG first.'"
        " for r in results}\n"
    )
    _, off_bytes = _off(SYNTHETIC, tmp_path)
    out = tmp_path / "on.sarif.json"
    proc = _run(SYNTHETIC, out, "on", _stub(tmp_path, body))
    assert proc.returncode == 0, proc.stderr[-2000:]
    on = json.loads(out.read_bytes())
    off = json.loads(off_bytes)
    for r_on, r_off in zip(on["runs"][0]["results"], off["runs"][0]["results"], strict=True):
        assert r_on["message"] == {
            "text": r_off["message"]["text"],
            "markdown": "Fix the SG first.",
        }
    assert "dropped" not in proc.stderr


# --- AI-9: core never imports the narrator ------------------------------------------


def test_core_never_imports_the_narrator_by_name() -> None:
    offenders = []
    mentions = []
    for path in sorted((REPO_ROOT / "src" / "ascc").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            if any(n.split(".")[0] == "ascc_narrator" for n in names):
                offenders.append(str(path.relative_to(REPO_ROOT)))
        if "ascc_narrator" in source:
            mentions.append(path.relative_to(REPO_ROOT).as_posix())
    assert offenders == []
    # The one place that names it: the string handed to importlib, and the CLI message.
    assert set(mentions) <= {"src/ascc/narration.py", "src/ascc/cli.py"}


# --- the contract records the operator decisions of 2026-12-06 ----------------------


def test_contract_records_the_decisions() -> None:
    text = (REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    section = " ".join(text.split("\n## AI layer (A3-AI)\n", 1)[1].split("\n## ", 1)[0].split())
    for term in (
        "longer than 1000 characters",
        "properties.chain_ids",
        "partialFingerprints asccDedupKey/v1",
        "keeps its deterministic message.text",
        "src/ascc/narration.py",
        "tests/test_ai_layer_core.py",
    ):
        assert term in section, term
