"""Control run on a live AWS account: the chain follows the instance role.

`fixtures/leaky_data_lake_control_run` holds Prowler's findings on one EC2 instance,
scanned twice on 2026-12-26: without an IAM role and with it. Nothing else changed in
what Prowler recorded about the instance, so the chain can only come from the role. Zero
chains count only because the other two edges are there: a scan that saw nothing would
give zero as well. The numbers of the whole run are in `run.json`; the README and the
module's README say what it shows and what it does not.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ascc.correlate.graph import Graph, build_graph, find_chains
from ascc.correlate.run import correlate
from ascc.ingest.prowler import ProwlerParser

REPO_ROOT = Path(__file__).resolve().parents[1]
RUN_DIR = REPO_ROOT / "fixtures" / "leaky_data_lake_control_run"
INSTANCE = "i-079d064ae1aa29c1d"
CHAIN = [
    "aws:ec2:security-group:sg-07fba593aa5bf0bae",
    f"aws:ec2:instance:{INSTANCE}",
    "aws:iam:role:datalake-etl-role",
    "aws:s3:bucket:datalake-raw-123456789012",
]


def _graph(phase: str) -> Graph:
    return build_graph(correlate([ProwlerParser().parse(RUN_DIR / phase / "prowler.json")]))


def _kinds(phase: str) -> list[str]:
    return sorted(edge.kind for edge in _graph(phase).edges)


def _instance_metadata(phase: str) -> list[dict]:
    findings = json.loads((RUN_DIR / phase / "prowler.json").read_text(encoding="utf-8"))
    return [
        resource["data"]["metadata"]
        for finding in findings
        for resource in finding["resources"]
        if resource["uid"].endswith(f":instance/{INSTANCE}")
    ]


def test_without_the_role_there_is_no_chain() -> None:
    assert find_chains(_graph("without-role")) == ()
    assert _kinds("without-role") == ["can_access", "exposes"]


def test_with_the_role_there_is_one_chain() -> None:
    chains = find_chains(_graph("with-role"))
    assert [[str(key) for key in chain.nodes] for chain in chains] == [CHAIN]
    assert _kinds("with-role") == ["assumes", "can_access", "exposes"]


def test_the_role_is_the_only_difference_on_the_instance() -> None:
    before, after = _instance_metadata("without-role"), _instance_metadata("with-role")
    assert len(before) == len(after) > 0
    for old, new in zip(before, after, strict=True):
        assert {key for key in old | new if old.get(key) != new.get(key)} == {"instance_profile"}
        assert old["instance_profile"] is None


def test_run_record_matches_the_findings() -> None:
    run = json.loads((RUN_DIR / "run.json").read_text(encoding="utf-8"))
    assert run["chains"] == {
        "without_role": len(find_chains(_graph("without-role"))),
        "with_role": len(find_chains(_graph("with-role"))),
        "with_role_and_public_canary": 1,
    }
    assert run["resources_left_after_destroy"] == 0
    assert run["anonymous_http"] == {"get_before": 403, "get_after": 200, "list_after": 403}


@pytest.mark.parametrize(
    ("doc", "claims"),
    [
        (
            "README.md",
            (
                "one instance, scanned twice on a live AWS account",
                "Without the role: 0 chains. With it: 1 chain",
                "one run in one account",
                "draws no path from the internet to a public bucket",
            ),
        ),
        (
            "sandbox/aws/leaky-data-lake/README.md",
            ("Result of the run on 2026-12-26", "fixtures/leaky_data_lake_control_run"),
        ),
        (
            "fixtures/leaky_data_lake_control_run/README.md",
            (
                "What this does not show",
                "The access itself was not tried",
                "one run in one account",
            ),
        ),
    ],
)
def test_docs_state_the_result_and_its_limits(doc: str, claims: tuple[str, ...]) -> None:
    path = REPO_ROOT / doc
    text = " ".join(path.read_text(encoding="utf-8").split()) if path.is_file() else ""
    assert [claim for claim in claims if claim not in text] == []
