"""The lock audit can fail, and says so when it did not look.

`scripts/audit_deps.py` asks pip-audit about every package uv.lock can install.
A scanner that skips a package, answers nothing or crashes must not read as
"no known vulnerabilities": a control pin with published advisories is audited
first, and the packages in the answer are compared with the packages asked
about. pip-audit drops requirements whose environment marker does not match the
machine it runs on without a word (colorama, win32 only), hence the second check.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "audit_deps.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "deps-audit.yml"
EXPORT = """\
colorama==0.4.6 ; sys_platform == 'win32' \\
    --hash=sha256:aa
rich==14.0.0 \\
    --hash=sha256:bb
"""
VULN = {"id": "PYSEC-2099-1", "fix_versions": ["9.9"], "aliases": ["CVE-2099-1"]}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("audit_deps", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeTools:
    """Stands in for uv and pip-audit; `answer` changes what pip-audit reports."""

    def __init__(self, export: str = EXPORT, vulnerable: tuple[str, ...] = ()) -> None:
        self.export = export
        self.export_rc = 0
        self.vulnerable = {"jinja2", *vulnerable}
        self.drop: set[str] = set()
        self.skip: set[str] = set()
        self.stdout: str | None = None
        self.seen: list[str] = []
        self.caches: list[str] = []

    def __call__(self, cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if cmd[:2] == ["uv", "export"]:
            return subprocess.CompletedProcess(cmd, self.export_rc, self.export, "export stderr")
        text = Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8")
        self.seen.append(text)
        self.caches.append(cmd[cmd.index("--cache-dir") + 1])
        deps = []
        for name, version in re.findall(r"^([a-z0-9._-]+)==(\S+)", text, re.MULTILINE):
            if name in self.drop:
                continue
            if name in self.skip:
                deps.append({"name": name, "skip_reason": "not found"})
                continue
            vulns = [VULN] if name in self.vulnerable else []
            deps.append({"name": name, "version": version, "vulns": vulns})
        found = any(d.get("vulns") for d in deps)
        out = json.dumps({"dependencies": deps}) if self.stdout is None else self.stdout
        return subprocess.CompletedProcess(cmd, 1 if found else 0, out, "audit stderr")


def _run(tools: FakeTools, *argv: str, monkeypatch: pytest.MonkeyPatch) -> int:
    module = _load()
    monkeypatch.setattr(module.subprocess, "run", tools)
    return module.main(list(argv))


def test_clean_lock_is_green_and_names_the_coverage(monkeypatch, capsys) -> None:
    tools = FakeTools()
    assert _run(tools, monkeypatch=monkeypatch) == 0
    out = capsys.readouterr().out
    assert "control: jinja2" in out
    assert "audited 2/2 packages" in out


def test_environment_markers_do_not_reach_the_scanner(monkeypatch) -> None:
    tools = FakeTools()
    _run(tools, monkeypatch=monkeypatch)
    assert "colorama==0.4.6 \\\n    --hash=sha256:aa" in tools.seen[-1]
    assert "sys_platform" not in tools.seen[-1]


def test_every_answer_is_fresh(monkeypatch) -> None:
    """pip-audit keeps the advisory service's answers: without a network a second
    run was green from that cache. Each call gets its own empty one."""
    tools = FakeTools()
    _run(tools, monkeypatch=monkeypatch)
    assert len(tools.caches) == 2
    assert len(set(tools.caches)) == 2
    assert not any(Path(c).exists() for c in tools.caches)


def test_vulnerable_package_is_red_and_named(monkeypatch, capsys) -> None:
    assert _run(FakeTools(vulnerable=("rich",)), monkeypatch=monkeypatch) == 1
    assert "rich 14.0.0 PYSEC-2099-1 CVE-2099-1 fixed in 9.9" in capsys.readouterr().out


def test_control_without_advisories_is_not_trusted(monkeypatch, capsys) -> None:
    tools = FakeTools()
    tools.vulnerable = set()
    assert _run(tools, monkeypatch=monkeypatch) == 3
    assert "control" in capsys.readouterr().err


@pytest.mark.parametrize("attr", ["drop", "skip"])
def test_package_missing_from_the_answer_is_not_trusted(attr, monkeypatch, capsys) -> None:
    tools = FakeTools()
    setattr(tools, attr, {"colorama"})
    assert _run(tools, monkeypatch=monkeypatch) == 3
    assert "colorama" in capsys.readouterr().err


@pytest.mark.parametrize("stdout", ["", "Traceback", "[]", '{"dependencies": null}'])
def test_unreadable_answer_is_not_trusted(stdout, monkeypatch) -> None:
    tools = FakeTools()
    tools.stdout = stdout
    assert _run(tools, monkeypatch=monkeypatch) == 3


def test_empty_or_failed_export_is_not_trusted(monkeypatch) -> None:
    assert _run(FakeTools(export="# nothing\n"), monkeypatch=monkeypatch) == 3
    tools = FakeTools()
    tools.export_rc = 2
    assert _run(tools, monkeypatch=monkeypatch) == 3


def test_drill_is_red_on_a_clean_lock(monkeypatch, capsys) -> None:
    assert _run(FakeTools(), "--drill", monkeypatch=monkeypatch) == 1
    assert "DRILL" in capsys.readouterr().out


def _jobs() -> dict[str, str]:
    jobs = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z-]+):\n", jobs, flags=re.MULTILINE)[1:]
    return dict(zip(parts[::2], parts[1::2], strict=True))


def test_workflow_audits_on_a_schedule_and_when_the_lock_changes() -> None:
    head = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[0]
    assert re.search(r"^  schedule:\n    - cron: \"\d+ \d+ \* \* \*\"$", head, re.MULTILINE)
    assert re.search(r"^      - \"?uv\.lock\"?$", head, re.MULTILINE)
    assert "run: just audit\n" in _jobs()["audit"]


def test_scanner_job_holds_no_secret() -> None:
    """The scanner is third-party code: the job that runs it gets no secret, and
    the job that needs the webhook runs no third-party code."""
    jobs = _jobs()
    assert set(jobs) == {"audit", "notify-failure"}
    assert "secrets." not in jobs["audit"]
    assert "permissions: {}" in jobs["notify-failure"]
    assert "uses:" not in jobs["notify-failure"]


def test_agent_is_asked_before_it_edits_tests() -> None:
    """An agent that may rewrite the tests can turn a red run green without
    fixing the code. `ask` prompts in every permission mode; `allow` never did.
    It covers the file-editing tools, not what a permitted command writes."""
    settings = json.loads((REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    rule = "Edit(./tests/**)"
    assert rule not in settings["permissions"]["allow"]
    assert rule in settings["permissions"].get("ask", [])
