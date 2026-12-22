"""The Claude Code Stop hook (.claude/hooks/stop-verify.sh).

Hooks run outside the Bash sandbox, and this one runs code the agent may edit.
The behaviour tests run the real hook with a real bwrap on a throwaway
repository. They skip where bwrap cannot start (CI runners, inside the hook's
own jail); the structural tests run everywhere.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK = REPO_ROOT / ".claude" / "hooks" / "stop-verify.sh"
SETTINGS = json.loads((REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))


def _bwrap_works() -> bool:
    if not (os.access("/usr/bin/bwrap", os.X_OK) and shutil.which("just") and shutil.which("jq")):
        return False
    cmd = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--unshare-all", "--proc", "/proc", "true"]
    return subprocess.run(cmd, capture_output=True, check=False).returncode == 0


needs_bwrap = pytest.mark.skipif(not _bwrap_works(), reason="bwrap, just or jq cannot run here")


def test_hook_is_registered_and_executable() -> None:
    (group,) = SETTINGS["hooks"]["Stop"]
    (hook,) = group["hooks"]
    assert hook["command"] == '"$CLAUDE_PROJECT_DIR"/.claude/hooks/stop-verify.sh'
    assert os.access(HOOK, os.X_OK)
    limit = next(
        int(line.split("=")[1].split()[0])
        for line in HOOK.read_text(encoding="utf-8").splitlines()
        if line.startswith("LIMIT=")
    )
    assert hook["timeout"] > limit + 40, "Claude Code would kill the hook before it can answer"


def test_agent_may_not_edit_the_hook_or_its_registration() -> None:
    assert "Edit(./.claude/**)" in SETTINGS["permissions"]["deny"]


def test_repository_code_runs_only_inside_the_jail() -> None:
    lines = [
        line
        for line in HOOK.read_text(encoding="utf-8").splitlines()
        if "just verify" in line and not line.lstrip().startswith("#") and "$(" in line
    ]
    assert len(lines) == 1
    assert '"${jail[@]}" just verify' in lines[0]


Run = Callable[..., tuple[dict, str]]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "home" / "repo"
    (root / ".claude" / "hooks").mkdir(parents=True)
    shutil.copy2(HOOK, root / ".claude" / "hooks" / HOOK.name)
    just = shutil.which("just")
    assert just
    (tmp_path / "home" / ".local" / "bin").mkdir(parents=True)
    shutil.copy2(Path(just).resolve(), tmp_path / "home" / ".local" / "bin" / "just")
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    ident = [
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "commit.gpgsign=false",
    ]
    for args in (["init", "-q"], [*ident, "commit", "-q", "--allow-empty", "-m", "init"]):
        subprocess.run(["git", *args], cwd=root, env=env, check=True)
    return root


@pytest.fixture
def run(repo: Path) -> Run:
    def _run(recipe: str, *, retry: bool = False, stdin: str | None = None) -> tuple[dict, str]:
        (repo / "justfile").write_text(
            "verify:\n    #!/usr/bin/env bash\n"
            + "".join(f"    {line}\n" for line in recipe.splitlines()),
            encoding="utf-8",
        )
        done = subprocess.run(
            [str(repo / ".claude" / "hooks" / HOOK.name)],
            input=json.dumps({"stop_hook_active": retry}) if stdin is None else stdin,
            env={"HOME": str(repo.parent), "PATH": "/usr/bin:/bin", "CANARY_ENV": "canary-env"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        log = (repo.parent / ".local/state/ascc-stop-verify/log.tsv").read_text(encoding="utf-8")
        outcome = log.splitlines()[-1].split("\t")[1]
        return (json.loads(done.stdout) if done.stdout else {}), outcome

    return _run


@needs_bwrap
def test_green_lets_the_turn_end_and_is_not_repeated(run: Run) -> None:
    assert run("exit 0") == ({}, "green")
    assert run("exit 0") == ({}, "unchanged")


@needs_bwrap
def test_red_blocks_once_then_reports(run: Run) -> None:
    # "No such file" on stderr is what would turn an exit-2 block into a no-op.
    recipe = "echo 'No such file or directory' >&2; exit 1"
    answer, outcome = run(recipe)
    assert (answer["decision"], outcome) == ("block", "red")
    assert "No such file or directory" in answer["reason"]
    answer, outcome = run(recipe, retry=True)
    assert "decision" not in answer
    assert outcome == "still-red" and "STILL RED" in answer["systemMessage"]


@needs_bwrap
def test_new_change_after_green_is_verified_again(run: Run, repo: Path) -> None:
    run("test ! -e broken")
    (repo / "broken").touch()
    answer, _ = run("test ! -e broken")
    assert answer["decision"] == "block"


@needs_bwrap
def test_unreadable_input_is_not_verified(run: Run) -> None:
    answer, outcome = run("exit 0", stdin="not json")
    assert outcome == "error" and "NOT VERIFIED" in answer["systemMessage"]


@needs_bwrap
def test_red_phase_marker_skips_and_expires(run: Run, repo: Path) -> None:
    run("exit 0")
    marker = repo.parent / ".local/state/ascc-stop-verify/red-phase"
    marker.touch()
    assert run("exit 1")[1] == "red-phase"
    old = marker.stat().st_mtime - 5 * 3600
    os.utime(marker, (old, old))
    assert run("exit 1")[1] == "red"


@needs_bwrap
def test_jail_hides_secrets_and_blocks_writes_and_network(run: Run, repo: Path) -> None:
    """Positive control first: the probe can read a normal file and says so."""
    home = repo.parent
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id").write_text("canary-ssh", encoding="utf-8")
    (repo / ".env").write_text("canary-dotenv", encoding="utf-8")
    (repo / "plain.txt").write_text("canary-plain", encoding="utf-8")
    probe = f"""cat plain.txt {home}/.ssh/id .env 2>&1
echo "env=[$CANARY_ENV]"
touch written 2>/dev/null && echo WROTE-REPO
touch .claude/hooks/x 2>/dev/null && echo WROTE-HOOKS
ls /run /var/run/docker.sock >/dev/null 2>&1 && echo SAW-RUN
echo "net=$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | paste -sd,)"
exit 1"""
    reason = run(probe)[0]["reason"]
    assert "canary-plain" in reason
    for leak in ("canary-ssh", "canary-dotenv", "canary-env", "WROTE-", "SAW-RUN"):
        assert leak not in reason, leak
    assert "net=lo\n" in reason + "\n"
    assert not (repo / "written").exists()
