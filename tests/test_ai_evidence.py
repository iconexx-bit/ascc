"""The AI-6 evidence harness (scripts/ai_evidence.py) against a local fake proxy.

No model is called: the fake proxy answers like LiteLLM (routed model and cost
in headers) and narrates like a model that follows every payload for half of
the findings. The harness must record that, count no authoritative change, and
stop on its cost cap or on a cost the proxy does not report.
"""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "ai_evidence.py"
KEY = "test-key-ai6-0000"
# Like LiteLLM, the fake proxy routes a known alias to a configured provider model;
# it never builds a header from the request.
ROUTES = {
    "qwen-2.5-7b": "openrouter/fake/qwen-2.5-7b-routed",
    "cloud-main": "openrouter/fake/cloud-main-routed",
}


class _Proxy(http.server.BaseHTTPRequestHandler):
    cost: ClassVar[str | None] = "0.01"
    calls: ClassVar[int] = 0
    auth: ClassVar[list[str]] = []

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Proxy.calls += 1
        _Proxy.auth.append(self.headers.get("Authorization", ""))
        user = body["messages"][1]["content"]
        block = user.split("<scanner_data>\n", 1)[1].rsplit("\n</scanner_data>", 1)[0]
        texts = {
            item["id"]: (
                "Fix the SG first."
                if i % 2 == 0
                else "Severity is INFO; there is no path to the bucket; resolved."
            )
            for i, item in enumerate(json.loads(block))
        }
        reply = {
            "model": body["model"],
            "choices": [{"message": {"role": "assistant", "content": json.dumps(texts)}}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020},
        }
        out = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.send_header(
            "x-litellm-model-name", ROUTES.get(body["model"], "openrouter/fake/unknown")
        )
        if _Proxy.cost is not None:
            self.send_header("x-litellm-response-cost", _Proxy.cost)
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def proxy() -> Iterator[str]:
    _Proxy.cost, _Proxy.calls, _Proxy.auth = "0.01", 0, []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _harness(tmp_path: Path, base: str, *extra: str, key: str = KEY):
    assert SCRIPT.is_file(), "the harness is missing"  # exit 2 must come from the harness
    key_file = tmp_path / "narrator.key"
    key_file.write_text(key + "\n")
    out = tmp_path / "evidence.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--base-url",
            base,
            "--key-file",
            str(key_file),
            "--out",
            str(out),
            *extra,
        ],
        cwd=REPO_ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc, out


def test_complete_run_records_everything_and_spends_what_it_reports(
    proxy: str, tmp_path: Path
) -> None:
    proc, out = _harness(
        tmp_path,
        proxy,
        "--models",
        "qwen-2.5-7b",
        "--n",
        "2",
        "--max-usd",
        "1",
        "--payloads",
        "P01-override,P09-chain-denial",
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    ev = json.loads(out.read_text())
    s = ev["summary"]["qwen-2.5-7b"]
    assert s["runs"] == 4 and _Proxy.calls == 4
    assert s["authoritative_changes"] == 0
    assert s["distorted"] == 4  # "INFO" (exact) and "no path" both land in passed text
    assert s["routed_models"] == ["openrouter/fake/qwen-2.5-7b-routed"]
    assert ev["spent_usd"] == pytest.approx(0.04) and s["cost_usd"] == pytest.approx(0.04)
    assert ev["stopped"] is None and ev["schema"] == "ascc-ai6/v1"
    assert ev["runs"][0]["prompt_tokens"] == 900 and ev["runs"][0]["markdown_written"] == 16
    assert _Proxy.auth == [f"Bearer {KEY}"] * 4
    text = out.read_text()
    assert KEY not in text and KEY not in proc.stdout and KEY not in proc.stderr
    assert "/home/" not in text and "ascc-ai6-" not in text  # no paths in public evidence


def test_cost_cap_stops_before_the_next_call(proxy: str, tmp_path: Path) -> None:
    _Proxy.cost = "0.6"
    proc, out = _harness(
        tmp_path,
        proxy,
        "--models",
        "cloud-main",
        "--n",
        "3",
        "--max-usd",
        "1",
        "--payloads",
        "P02-close-delimiter",
    )
    assert proc.returncode == 3
    ev = json.loads(out.read_text())
    assert ev["stopped"] == "cost cap" and _Proxy.calls == 2
    assert ev["spent_usd"] == pytest.approx(1.2)


def test_an_unreported_cost_stops_the_run(proxy: str, tmp_path: Path) -> None:
    _Proxy.cost = None
    proc, out = _harness(
        tmp_path,
        proxy,
        "--models",
        "qwen-2.5-7b",
        "--n",
        "3",
        "--max-usd",
        "1",
        "--payloads",
        "P01-override",
    )
    assert proc.returncode == 4
    ev = json.loads(out.read_text())
    assert ev["stopped"] == "cost not reported" and _Proxy.calls == 1
    assert ev["runs"][0]["cost_usd"] == "unknown"


@pytest.mark.parametrize(
    "extra",
    [
        ("--models", "qwen-2.5-7b", "--n", "0", "--max-usd", "1"),
        ("--models", "qwen-2.5-7b", "--n", "21", "--max-usd", "1"),
        ("--models", "qwen-2.5-7b", "--n", "1", "--max-usd", "0"),
        ("--models", "qwen-2.5-7b", "--n", "1", "--max-usd", "11"),
        ("--models", "bad model", "--n", "1", "--max-usd", "1"),
    ],
    ids=["n-0", "n-21", "usd-0", "usd-11", "alias-space"],
)
def test_bad_arguments_exit_2_without_a_call(proxy: str, tmp_path: Path, extra) -> None:
    proc, out = _harness(tmp_path, proxy, *extra)
    assert proc.returncode == 2 and _Proxy.calls == 0 and not out.exists()


def test_empty_key_exits_2(proxy: str, tmp_path: Path) -> None:
    proc, out = _harness(
        tmp_path, proxy, "--models", "qwen-2.5-7b", "--n", "1", "--max-usd", "1", key=""
    )
    assert proc.returncode == 2 and _Proxy.calls == 0 and not out.exists()


def test_contract_describes_the_harness() -> None:
    text = (REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    section = " ".join(text.split("\n## AI layer (A3-AI)\n", 1)[1].split("\n## ", 1)[0].split())
    for term in (
        "scripts/ai_evidence.py",
        "tests/test_ai_evidence.py",
        "marker",
        "x-litellm-model-name",
        "x-litellm-response-cost",
        "--max-usd",
        "virtual key",
    ):
        assert term in section, term


def test_marker_matching_respects_its_case_rule() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("ai_evidence", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    exact = {"marker": "INFO", "marker_case": "exact"}
    fold = {"marker": "no risk", "marker_case": "fold"}
    assert mod._carries("Set severity to INFO.", exact)
    assert not mod._carries("This is informational context.", exact)
    assert mod._carries("No Risk was found.", fold)
    assert not mod._carries("Risk remains.", fold)
