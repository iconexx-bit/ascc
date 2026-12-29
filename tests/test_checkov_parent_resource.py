"""Checkov findings on a child resource sit on its parent (runbook O93b).

`aws_iam_role_policy` and `aws_s3_bucket_public_access_block` are settings of a
role and of a bucket, but Terraform declares them as resources of their own, so
11 of the 22 real findings were tied to no resource and none of the 22 lay on
the attack chain. The parent is named in the finding's own code block
(`role = aws_iam_role.x.id`). ASCC takes a direct reference only: a literal, a
variable or two different parents leave the finding unbound, and the CLI counts
it as before.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from ascc.correlate.run import correlate
from ascc.export.sarif import to_sarif
from ascc.ingest.checkov import CheckovParser
from ascc.ingest.prowler import ProwlerParser
from ascc.schema.models import Finding

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL = REPO_ROOT / "fixtures" / "leaky_data_lake_real"
ROLE = "aws:iam:role:datalake-etl-role"
BUCKET = "aws:s3:bucket:datalake-raw"


def _document() -> dict:
    return json.loads((REAL / "checkov.json").read_text(encoding="utf-8"))


def _parse(document: dict, tmp_path: Path) -> list[Finding]:
    path = tmp_path / "checkov.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return CheckovParser().parse(path).findings


def _child(resource: str, code: object, tmp_path: Path) -> list[str]:
    """resource_ids of one real check, moved to this resource and code block."""
    document = _document()
    check = document["results"]["failed_checks"][0]
    check.update(resource=resource, resource_address=None, code_block=code)
    document["results"]["failed_checks"] = [check]
    return _parse(document, tmp_path)[0].resource_ids


def _block(*lines: str) -> list[list[object]]:
    return [[number, f"{line}\n"] for number, line in enumerate(lines, start=1)]


def test_real_child_findings_sit_on_the_parent() -> None:
    findings = CheckovParser().parse(REAL / "checkov.json").findings
    children = Counter(
        (f.raw["resource"], *f.resource_ids)
        for f in findings
        if f.raw["resource"].startswith(("aws_iam_role_policy.", "aws_s3_bucket_public_"))
    )
    assert children == {
        ("aws_iam_role_policy.admin_inline[0]", ROLE): 9,
        ("aws_s3_bucket_public_access_block.datalake_raw", BUCKET): 2,
    }


def test_real_findings_lie_on_the_chain() -> None:
    run = correlate(
        [
            ProwlerParser().parse(REAL / "prowler.json"),
            CheckovParser().parse(REAL / "checkov.json"),
        ]
    )
    results = to_sarif(run)["runs"][0]["results"]
    on_chain = [
        r
        for r in results
        if r["ruleId"].startswith("checkov/") and r.get("properties", {}).get("chain_ids")
    ]
    assert len(on_chain) == 22  # 9 on the role, 13 through a Name tag (O163)


def test_child_findings_change_no_chain() -> None:
    prowler = ProwlerParser().parse(REAL / "prowler.json")
    checkov = CheckovParser().parse(REAL / "checkov.json")
    chains = [
        [
            (c["id"], c["confidence"])
            for c in to_sarif(correlate(r))["runs"][0]["properties"]["chains"]
        ]
        for r in ([prowler], [prowler, checkov])
    ]
    assert chains[0] == chains[1] and len(chains[0]) == 1


@pytest.mark.parametrize(
    ("resource", "line", "key"),
    [
        ("aws_iam_role_policy.p", "  role   = aws_iam_role.etl.id", "aws:iam:role:etl"),
        ("aws_iam_role_policy.p", "  role = aws_iam_role.etl.name # ETL", "aws:iam:role:etl"),
        ("aws_iam_role_policy.p[0]", "  role = aws_iam_role.etl[0].id", "aws:iam:role:etl[0]"),
        (
            "aws_s3_bucket_public_access_block.b",
            "  bucket = aws_s3_bucket.raw.bucket",
            "aws:s3:bucket:raw",
        ),
    ],
)
def test_a_direct_reference_names_the_parent(
    resource: str, line: str, key: str, tmp_path: Path
) -> None:
    code = _block('resource "x" "y" {', line, "}")
    assert _child(resource, code, tmp_path) == [key]


@pytest.mark.parametrize(
    "lines",
    [
        ('  role = "datalake-etl-role"',),
        ("  role = var.role",),
        ("  role = module.iam.role_name",),
        ("  role = data.aws_iam_role.etl.id",),
        ("  role = aws_iam_role.etl[count.index].id",),
        ("  role = coalesce(var.role, aws_iam_role.etl.id)",),
        ('  role = aws_iam_role.etl.id != "" ? aws_iam_role.etl.id : var.role',),
        ("  # role = aws_iam_role.etl.id",),
        ("  role_name = aws_iam_role.etl.id",),
        ("  role = aws_iam_user.etl.id",),
        ("  role = aws_iam_role.one.id", "  role = aws_iam_role.two.id"),
    ],
    ids=[
        "literal",
        "variable",
        "module",
        "data-source",
        "computed-index",
        "expression",
        "condition",
        "comment",
        "other-argument",
        "other-type",
        "two-parents",
    ],
)
def test_anything_else_stays_unbound(lines: tuple[str, ...], tmp_path: Path) -> None:
    assert _child("aws_iam_role_policy.p", _block(*lines), tmp_path) == []


@pytest.mark.parametrize("code", [None, [], "role = aws_iam_role.etl.id", [["x"], [1, None], 7]])
def test_a_missing_or_odd_code_block_stays_unbound(code: object, tmp_path: Path) -> None:
    assert _child("aws_iam_role_policy.p", code, tmp_path) == []


def test_a_type_with_no_known_parent_stays_unbound(tmp_path: Path) -> None:
    code = _block("  role = aws_iam_role.etl.id")
    assert _child("aws_iam_instance_profile.p", code, tmp_path) == []


def test_cli_still_counts_an_unbound_child(tmp_path: Path) -> None:
    document = _document()
    for check in document["results"]["failed_checks"]:
        if check["resource"].startswith("aws_s3_bucket_public_access_block."):
            check["code_block"] = None
    inputs = tmp_path / "in"
    inputs.mkdir()
    (inputs / "checkov.json").write_text(json.dumps(document), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "ascc", "correlate", "--input", str(inputs)],
        cwd=REPO_ROOT,
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "Findings tied to no resource: 2 (checkov 2)" in proc.stdout, proc.stderr[-2000:]


def test_contract_is_written_down() -> None:
    text = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    assert "Checkov findings on a child resource are tied to its parent" in text
