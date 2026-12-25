"""The AWS sandbox module keeps its safety properties and commits no account data.

`sandbox/aws/leaky-data-lake` builds a deliberately vulnerable environment in a real
account. Terraform itself is not a test dependency, so these are checks on the text:
the limits its README promises are in `main.tf`, the public bucket is opt-in, the
control run cannot pass on an unchanged instance, the provider is pinned to one version
by both the module and the lock file, and git ignores state and plan files, which carry
the account ID.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE = REPO_ROOT / "sandbox" / "aws" / "leaky-data-lake"


def _main() -> str:
    text = (MODULE / "main.tf").read_text(encoding="utf-8")
    return re.sub(r"[ \t]+", " ", text)


def _variable(name: str) -> str:
    match = re.search(rf'^variable "{name}" \{{\n(.*?)^\}}', _main(), re.MULTILINE | re.DOTALL)
    assert match, f"variable {name} is missing"
    return match.group(1)


def test_public_bucket_is_opt_in_and_limited_to_the_canary() -> None:
    assert "default = false" in _variable("public_bucket")
    main = _main()
    assert "block_public_policy = !var.public_bucket" in main
    assert "restrict_public_buckets = !var.public_bucket" in main
    policy = main.split('resource "aws_s3_bucket_policy"', 1)[1].split("\n}\n", 1)[0]
    assert "count = var.public_bucket ? 1 : 0" in policy
    assert re.findall(r"Action = (.*)", policy) == ['"s3:GetObject"']
    assert re.findall(r"Resource = (.*)", policy) == [
        '"${aws_s3_bucket.datalake_raw.arn}/canary/*"'
    ]


def test_limits_named_in_the_readme_are_in_the_module() -> None:
    main = _main()
    assert "allowed_account_ids = [var.expected_account_id]" in main
    assert "default =" not in _variable("expected_account_id")
    assert "systemctl disable --now sshd.service sshd.socket" in main
    assert not re.search(r"^ *key_name *=", main, re.MULTILINE)
    assert 'http_tokens = "required"' in main
    assert "http_put_response_hop_limit = 1" in main
    assert "shutdown -h +${var.ttl_minutes}" in main
    assert 'instance_initiated_shutdown_behavior = "terminate"' in main
    assert "var.ttl_minutes >= 15 && var.ttl_minutes <= 240" in main
    readme = " ".join((MODULE / "README.md").read_text(encoding="utf-8").split())
    assert "`ttl_minutes` (15 to 240)" in readme
    assert "The TTL covers the instance only." in readme


def test_control_run_cannot_pass_on_an_unchanged_instance() -> None:
    main = _main()
    assert "var.attach_instance_profile ? aws_iam_instance_profile.datalake_etl.name : null" in main
    instance = main.split('resource "aws_instance" "datalake_etl"', 1)[1].split("\n}\n", 1)[0]
    assert "postcondition {" in instance
    assert "self.iam_instance_profile" in instance.split("postcondition {", 1)[1]


def test_provider_version_is_pinned_twice_to_the_same_version() -> None:
    wanted = re.findall(r'version = "= ([0-9.]+)"', _main().split("required_providers", 1)[1])
    lock = (MODULE / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert re.findall(r'version\s+= "([0-9.]+)"', lock) == wanted
    assert len(wanted) == 1


@pytest.mark.parametrize(
    "name",
    ["terraform.tfstate", "terraform.tfstate.backup", "sandbox.tfplan", "x.tfvars", ".terraform/x"],
)
def test_git_ignores_files_with_account_data(name: str) -> None:
    path = MODULE.relative_to(REPO_ROOT) / name
    proc = subprocess.run(["git", "check-ignore", "-q", str(path)], cwd=REPO_ROOT, check=False)
    assert proc.returncode == 0, f"{path} is not ignored"


def test_module_text_carries_no_account_id() -> None:
    for path in sorted(MODULE.iterdir()):
        if path.is_file() and path.name in ("main.tf", "README.md"):
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"(?<!\d)\d{12}(?!\d)", text), path.name
