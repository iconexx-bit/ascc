"""Known vulnerabilities in every package uv.lock can install.

Run it with `just audit`: extras and development groups are included. Two checks
keep a green result honest. A control pin with published advisories is audited
first and must be reported. Then the packages in the answer must be the packages
in the lock: pip-audit silently drops a requirement whose environment marker does
not match this machine, so markers are removed before it sees them.

Advisory texts are never printed: they are written by strangers, the ids are enough.

Exit codes: 0 clean, 1 known vulnerabilities, 2 usage, 3 the audit did not run or
cannot be trusted.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONTROL = (
    "jinja2==2.10 --hash=sha256:74c935a1b8bb9a3947c50a54766a969d4846290e1e788ea44c1392163723c3bd\n"
)
EXPORT = ["uv", "export", "--locked", "--all-extras", "--all-groups", "--no-emit-project", "-q"]
# pip-audit is pinned; its own dependencies resolve to releases at least a week old.
AUDIT = ["uvx", "--exclude-newer", "7 days", "pip-audit==2.10.1"]
AUDIT_FLAGS = ["--require-hashes", "--disable-pip", "--format", "json"]
PIN = re.compile(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)", re.MULTILINE)
MARKER = re.compile(r"^([A-Za-z0-9._-]+==[^\s;\\]+)[ \t]*;[^\\\n]*?([ \t]*\\)?$", re.MULTILINE)

Found = dict[str, tuple[str, list[dict]]]


class AuditError(Exception):
    """The audit did not run, or its answer does not cover the question."""


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def export_lock() -> str:
    done = subprocess.run(EXPORT, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise AuditError(f"uv export failed (rc {done.returncode}): {done.stderr.strip()[-400:]}")
    return MARKER.sub(lambda m: m.group(1) + (" \\" if m.group(2) else ""), done.stdout)


def audit(requirements: str) -> Found:
    """{package: (version, vulnerabilities)} for exactly the pins in `requirements`."""
    asked = {_canonical(name) for name, _ in PIN.findall(requirements)}
    if not asked:
        raise AuditError("nothing to audit: no pinned packages")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "requirements.txt"
        path.write_text(requirements, encoding="utf-8")
        # An empty cache each time: a cached answer would look like a fresh one.
        cmd = [*AUDIT, *AUDIT_FLAGS, "--cache-dir", str(Path(tmp) / "cache"), "-r", str(path)]
        done = subprocess.run(cmd, capture_output=True, text=True, check=False)
    try:
        answer = json.loads(done.stdout)["dependencies"]
        found = {
            _canonical(dep["name"]): (dep["version"], dep["vulns"])
            for dep in answer
            if "skip_reason" not in dep
        }
    except (ValueError, KeyError, TypeError) as exc:
        tail = done.stderr.strip()[-400:]
        raise AuditError(
            f"no readable answer from pip-audit (rc {done.returncode}): {tail}"
        ) from exc
    if set(found) != asked:
        raise AuditError(f"answer does not cover the lock, differs in {sorted(asked ^ set(found))}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Known vulnerabilities in uv.lock.")
    parser.add_argument(
        "--drill",
        action="store_true",
        help="audit the vulnerable control instead of the lock: must end red",
    )
    args = parser.parse_args(argv)
    try:
        control = audit(CONTROL)
        advisories = sum(len(vulns) for _, vulns in control.values())
        if not advisories:
            raise AuditError("the control has no advisories: the scanner does not see them")
        print(f"control: jinja2 2.10, {advisories} advisories found, as expected")
        if args.drill:
            print("DRILL: auditing the control as if it were the lock")
        found = control if args.drill else audit(export_lock())
    except (AuditError, OSError) as exc:
        print(f"audit not trusted: {exc}", file=sys.stderr)
        return 3
    print(f"audited {len(found)}/{len(found)} packages")
    vulnerable = False
    for name, (version, vulns) in sorted(found.items()):
        for vuln in vulns:
            vulnerable = True
            aliases = " ".join(vuln.get("aliases") or ())
            fixed = ", ".join(vuln.get("fix_versions") or ()) or "no release"
            print(f"{name} {version} {vuln['id']} {aliases} fixed in {fixed}")
    if not vulnerable:
        print("no known vulnerabilities")
    return int(vulnerable)


if __name__ == "__main__":
    sys.exit(main())
