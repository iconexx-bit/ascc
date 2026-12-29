"""The Name tag joins a live resource with the name other scanners use (runbook O163).

Trivy and Checkov read Terraform, so they know a resource by its Terraform
name (`datalake_etl_sg`). Prowler reads the account and knows it by its ID
(`sg-...`). The bridge between the two took the other name from
`resources[].name`. In the synthetic fixture that field holds the name; Prowler
5.46 writes the ID there for an instance and a security group and the full name
for a bucket, and puts the short name in the Name tag. So on real output 18 of
the 27 Trivy and Checkov findings stayed off the attack chain, although they
describe resources on it.

A Name tag is weaker than an ID: anyone who may tag a resource writes it, and
nothing makes it unique. So a link by Name tag has its own method and a lower
confidence, it is drawn only when one live resource carries the name, and it
adds findings to a node without making the node an entry of a chain.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from collections import Counter
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from ascc.correlate.graph import build_graph
from ascc.correlate.run import CorrelationRun, correlate
from ascc.export.sarif import graph_properties, to_sarif
from ascc.ingest.checkov import CheckovParser
from ascc.ingest.prowler import ProwlerParser
from ascc.ingest.trivy import TrivyParser
from ascc.schema.models import BridgeFact, ScanRun
from ascc.store.policy import MAX_CONFIDENCE, TTL

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL = REPO_ROOT / "fixtures" / "leaky_data_lake_real"
METHOD = "name_tag"
SG = "aws:ec2:security-group:sg-0586c5b38f77d2611"
INSTANCE = "aws:ec2:instance:i-0b861a4f57ea57684"
TERMINATED = "aws:ec2:instance:i-0c769bc09bb9140ea"
BUCKET = "aws:s3:bucket:datalake-raw-123456789012"
SG_NAME = "aws:ec2:security-group:datalake-etl-sg"
INSTANCE_NAME = "aws:ec2:instance:datalake-etl"
BUCKET_NAME = "aws:s3:bucket:datalake-raw"
AMBIGUOUS_LINE = "Names carried by several resources, not joined: 1"


def _entries() -> list[dict]:
    return json.loads((REAL / "prowler.json").read_text(encoding="utf-8"))


def _resources(entries: list[dict], uid_part: str) -> list[dict]:
    found = [r for e in entries for r in e["resources"] if uid_part in r["uid"]]
    assert found, uid_part
    return found


def _set_name(resource: dict, name: str) -> None:
    tags = [t for t in resource["data"]["metadata"].get("tags") or [] if t["Key"] != "Name"]
    resource["data"]["metadata"]["tags"] = [*tags, {"Key": "Name", "Value": name}]


def _prowler(entries: list[dict], tmp_path: Path, name: str = "prowler.json") -> ScanRun:
    path = tmp_path / name
    path.write_text(json.dumps(entries), encoding="utf-8")
    return ProwlerParser().parse(path)


def _static() -> list[ScanRun]:
    return [
        TrivyParser().parse(REAL / "trivy-config.json"),
        TrivyParser().parse(REAL / "trivy-rootfs.json"),
        CheckovParser().parse(REAL / "checkov.json"),
    ]


def _real_prowler() -> ScanRun:
    return ProwlerParser().parse(REAL / "prowler.json")


def _tag_facts(run: ScanRun) -> list[BridgeFact]:
    return [f for f in run.bridge_facts if f.method == METHOD]


def _on_chain(run: CorrelationRun) -> Counter[str]:
    """Findings on a chain, by scanner."""
    return Counter(
        result["ruleId"].split("/")[0]
        for result in to_sarif(run)["runs"][0]["results"]
        if result.get("properties", {}).get("chain_ids")
    )


def _cluster_of(run: CorrelationRun, key: str) -> set[str]:
    for cluster in run.clusters:
        members = {str(k) for k in cluster.keys}
        if key in members:
            return members
    return {key}


def _ambiguous(run: CorrelationRun) -> list[str]:
    return [str(name) for name in run.ambiguous_names]


def _second(entries: list[dict], uid_part: str, old: str, new: str, status: str) -> list[dict]:
    """One check of that resource again, on another resource with the same tags."""
    entry = next(e for e in entries if any(uid_part in r["uid"] for r in e["resources"]))
    clone = json.loads(json.dumps(entry).replace(old, new))
    clone["status_code"] = status
    return [clone]


# -- what the link is for -------------------------------------------------------


def test_real_trivy_and_checkov_findings_lie_on_the_chain() -> None:
    run = correlate([_real_prowler(), *_static()])
    on_chain = _on_chain(run)
    assert (on_chain["trivy"], on_chain["checkov"]) == (5, 22)
    assert _ambiguous(run) == []


def test_link_has_its_own_method_and_a_lower_confidence() -> None:
    facts = [f for f in _real_prowler().bridge_facts if f.method == METHOD]
    assert {(str(f.left), str(f.right)) for f in facts} == {
        (INSTANCE_NAME, INSTANCE),
        (SG_NAME, SG),
        (BUCKET_NAME, BUCKET),
    }
    assert {f.confidence for f in facts} == {0.5}
    assert MAX_CONFIDENCE[METHOD] == 0.5 < MAX_CONFIDENCE["observed_together"]
    assert TTL[METHOD] == timedelta(days=7)


def test_terminated_instance_carries_no_name(tmp_path: Path) -> None:
    for state in ("terminated", "shutting-down"):
        entries = _entries()
        for resource in _resources(entries, "i-0c769bc09bb9140ea"):
            resource["data"]["metadata"]["state"] = state
        run = correlate([_prowler(entries, tmp_path), *_static()])
        assert _cluster_of(run, INSTANCE) == {INSTANCE, INSTANCE_NAME}, state
        assert _cluster_of(run, TERMINATED) == {TERMINATED}, state


# -- a name that does not say which resource is meant ----------------------------


def test_name_on_two_running_instances_joins_neither(tmp_path: Path) -> None:
    entries = _entries()
    for resource in _resources(entries, "i-0c769bc09bb9140ea"):
        resource["data"]["metadata"]["state"] = "running"
    run = correlate([_prowler(entries, tmp_path), *_static()])
    assert _ambiguous(run) == [INSTANCE_NAME]
    assert _cluster_of(run, INSTANCE) == {INSTANCE}
    assert _cluster_of(run, TERMINATED) == {TERMINATED}
    assert _on_chain(run)["checkov"] == 22 - 3
    assert graph_properties(run)["graph_stats"]["ambiguous_names"] == 1


def test_a_resource_without_a_failed_check_still_carries_its_name(tmp_path: Path) -> None:
    entries = _entries()
    entries += _second(
        entries, "sg-0586c5b38f77d2611", "0586c5b38f77d2611", "0aaaaaaaaaaaaaaa1", "PASS"
    )
    run = correlate([_prowler(entries, tmp_path), *_static()])
    assert _ambiguous(run) == [SG_NAME]
    assert _cluster_of(run, SG) == {SG}


def test_an_incomplete_passed_check_does_not_stop_the_run(tmp_path: Path) -> None:
    """Passed checks are read for their names only: one that names no resource
    in the usual way is passed over, as it was before they were read."""
    entries = _entries()
    source = next(
        e
        for e in entries
        if e["status_code"] == "PASS" and "i-0b861a4f57ea57684" in e["resources"][0]["uid"]
    )
    for resources in (None, [], ["x"], [{"type": "AwsEc2Instance"}], [{"uid": None}]):
        entries.append({**source, "resources": resources})
    instance = source["resources"][0]
    for data in (None, [], {"metadata": None}, {"metadata": {"tags": [None, {"Key": "Name"}]}}):
        entries.append({**source, "resources": [{**instance, "data": data}]})
    entries.append({**source, "resources": [{**instance, "tags": ["x"], "data": None}]})
    run = correlate([_prowler(entries, tmp_path), *_static()])
    assert _on_chain(run) == _on_chain(correlate([_real_prowler(), *_static()]))


def test_the_name_may_come_from_a_passed_check_alone(tmp_path: Path) -> None:
    entries = _entries()
    for entry in entries:
        for resource in entry["resources"]:
            if entry["status_code"] == "FAIL" and "i-0b861a4f57ea57684" in resource["uid"]:
                resource["data"]["metadata"].pop("tags")
    run = correlate([_prowler(entries, tmp_path), *_static()])
    assert _cluster_of(run, INSTANCE) == {INSTANCE, INSTANCE_NAME}


def test_the_other_resource_may_be_in_another_file(tmp_path: Path) -> None:
    entries = _entries()
    other = _second(
        entries, "sg-0586c5b38f77d2611", "0586c5b38f77d2611", "0aaaaaaaaaaaaaaa1", "PASS"
    )
    runs = [_prowler(entries, tmp_path), _prowler(other, tmp_path, "other-region.json")]
    run = correlate([*runs, *_static()])
    assert _ambiguous(run) == [SG_NAME]
    assert _cluster_of(run, SG) == {SG}


@pytest.mark.parametrize("tagged", [True, False], ids=["tagged", "untagged"])
def test_a_name_that_is_another_buckets_own_name_joins_nothing(
    tagged: bool, tmp_path: Path
) -> None:
    """A bucket really called datalake-raw exists; the tag of the other one says
    datalake-raw too. Joining them would make two buckets one node."""
    entries = _entries()
    other = _second(
        entries,
        "arn:aws:s3:::datalake-raw",
        "datalake-raw-123456789012",
        "datalake-raw",
        "PASS",
    )
    if not tagged:
        other[0]["resources"][0]["data"]["metadata"].pop("tags")
    run = correlate([_prowler(entries + other, tmp_path), *_static()])
    assert _ambiguous(run) == [BUCKET_NAME]
    assert _cluster_of(run, BUCKET) == {BUCKET}


def test_another_resources_id_as_name_joins_nothing(tmp_path: Path) -> None:
    entries = _entries()
    for resource in _resources(entries, "i-0c769bc09bb9140ea"):
        resource["data"]["metadata"]["state"] = "running"
        _set_name(resource, "i-0b861a4f57ea57684")
    run = correlate([_prowler(entries, tmp_path), *_static()])
    assert _cluster_of(run, INSTANCE) == {INSTANCE, INSTANCE_NAME}
    assert _cluster_of(run, TERMINATED) == {TERMINATED}


def test_the_id_may_be_a_name_for_another_scanner_too(tmp_path: Path) -> None:
    """A host scan named after the instance ID resolves the ID as a name; the
    tag still belongs to the live resource."""
    by_id = CheckovParser().parse(REAL / "checkov.json")
    resource = by_id.resources[INSTANCE_NAME]
    key = next(r.key for r in _real_prowler().resources.values() if str(r.key) == INSTANCE)
    by_id.resources[INSTANCE] = replace(
        resource, key=key, resolutions=[replace(r, key=key) for r in resource.resolutions]
    )
    run = correlate([_real_prowler(), by_id])
    assert _cluster_of(run, INSTANCE) == {INSTANCE, INSTANCE_NAME}
    from_store = correlate([by_id], extra_facts=_tag_facts(_real_prowler()))
    assert _cluster_of(from_store, INSTANCE) == {INSTANCE, INSTANCE_NAME}


def test_role_is_not_joined_by_its_name_tag(tmp_path: Path) -> None:
    """A role has a real name in its ARN; a tag must not lend it another one."""
    entries = _entries()
    for resource in _resources(entries, "role/managed/AccountFullAccessRole"):
        _set_name(resource, "datalake-etl-role")
    assert not any(
        f.method == METHOD and ":iam:" in str(f.left)
        for f in _prowler(entries, tmp_path).bridge_facts
    )


# -- what the link must not change ----------------------------------------------


def _chain_view(run: CorrelationRun) -> list[tuple]:
    return [
        (c["id"], c["confidence"], c["edges"], [n["entry_findings"] for n in c["nodes"]])
        for c in graph_properties(run)["chains"]
    ]


@pytest.mark.parametrize("closed", [False, True], ids=["group-open", "group-closed-live"])
def test_link_makes_no_node_an_entry(closed: bool, tmp_path: Path) -> None:
    """Terraform says that the group is open. Where the account says that it is
    closed, a chain must not start from it because of a tag."""
    entries = _entries()
    if closed:
        entries = [
            e
            for e in entries
            if not e["metadata"]["event_code"].startswith("ec2_securitygroup_allow")
        ]
        group = copy.deepcopy(
            next(e for e in _entries() if "sg-0586c5b38f77d2611" in e["resources"][0]["uid"])
        )
        group["metadata"]["event_code"] = "ec2_securitygroup_default_restrict_traffic"
        entries.append(group)
    prowler = _prowler(entries, tmp_path)
    alone, joined = correlate([prowler]), correlate([prowler, *_static()])
    assert SG_NAME in _cluster_of(joined, SG)
    assert _chain_view(joined) == _chain_view(alone)


def test_node_keeps_the_key_of_the_live_resource(tmp_path: Path) -> None:
    """`web-sg` sorts after `sg-...`: the node, and with it the chain ID, must
    not take the name of a tag."""
    entries = _entries()
    for resource in _resources(entries, "sg-0586c5b38f77d2611"):
        _set_name(resource, "web-sg")
    trivy = tmp_path / "trivy.json"
    text = (REAL / "trivy-config.json").read_text(encoding="utf-8")
    trivy.write_text(text.replace("datalake_etl_sg", "web_sg"), encoding="utf-8")
    prowler = _prowler(entries, tmp_path)
    run = correlate([prowler, TrivyParser().parse(trivy)])
    assert _cluster_of(run, SG) == {SG, "aws:ec2:security-group:web-sg"}
    assert _chain_view(run) == _chain_view(correlate([prowler]))


def test_a_name_no_other_scanner_uses_is_left_alone() -> None:
    """Prowler on its own: a tag is no second key and no ghost member."""
    run = correlate([_real_prowler()])
    assert _ambiguous(run) == []
    assert not [f for c in run.clusters for f in c.facts if f.method == METHOD]
    assert SG_NAME not in json.dumps(to_sarif(run))


# -- history (--store) ------------------------------------------------------------


def test_history_links_a_name_that_this_run_does_not_see() -> None:
    run = correlate(_static(), extra_facts=_tag_facts(_real_prowler()))
    assert _cluster_of(run, SG_NAME) == {SG_NAME, SG}
    assert _ambiguous(run) == []


def test_this_run_outranks_history(tmp_path: Path) -> None:
    """The instance was replaced: the tag of the old one is only in the store."""
    old = _prowler(
        json.loads(json.dumps(_entries()).replace("i-0b861a4f57ea57684", "i-0aaaaaaaaaaaaaaa1")),
        tmp_path,
    )
    run = correlate([_real_prowler(), *_static()], extra_facts=_tag_facts(old))
    assert _cluster_of(run, INSTANCE) == {INSTANCE, INSTANCE_NAME}
    assert _ambiguous(run) == []


def test_two_owners_in_history_join_neither(tmp_path: Path) -> None:
    other = _prowler(
        json.loads(json.dumps(_entries()).replace("i-0b861a4f57ea57684", "i-0aaaaaaaaaaaaaaa1")),
        tmp_path,
    )
    history = [*_tag_facts(_real_prowler()), *_tag_facts(other)]
    run = correlate(_static(), extra_facts=history)
    assert _cluster_of(run, INSTANCE_NAME) == {INSTANCE_NAME}
    assert _ambiguous(run) == [INSTANCE_NAME]


# -- what the operator reads -------------------------------------------------------


def _cli(directory: Path) -> str:
    cmd = [sys.executable, "-m", "ascc", "correlate", "--input", str(directory)]
    proc = subprocess.run(cmd, check=False, cwd=REPO_ROOT, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return " ".join(proc.stdout.split())


def test_cli_counts_names_it_did_not_join(tmp_path: Path) -> None:
    assert "Names carried by several resources" not in _cli(REAL)
    entries = _entries()
    for resource in _resources(entries, "i-0c769bc09bb9140ea"):
        resource["data"]["metadata"]["state"] = "running"
    (tmp_path / "prowler.json").write_text(json.dumps(entries), encoding="utf-8")
    for name in ("trivy-config.json", "trivy-rootfs.json", "checkov.json"):
        (tmp_path / name).write_bytes((REAL / name).read_bytes())
    assert AMBIGUOUS_LINE in _cli(tmp_path)


def test_no_stat_when_every_name_was_clear() -> None:
    stats = graph_properties(correlate([_real_prowler(), *_static()]))["graph_stats"]
    assert "ambiguous_names" not in stats


def test_node_members_show_the_joined_name() -> None:
    graph = build_graph(correlate([_real_prowler(), *_static()]))
    members = {str(n.key): sorted(map(str, n.members)) for n in graph.nodes}
    assert members[SG] == [SG_NAME, SG]
    assert members[INSTANCE] == [INSTANCE_NAME, INSTANCE]
    assert members[BUCKET] == [BUCKET_NAME, BUCKET]


@pytest.mark.parametrize(
    ("doc", "claims"),
    [
        (
            "README.md",
            (
                "| 0.5 | `name_tag` |",
                "A link by Name tag adds findings to a node; it never starts a chain",
            ),
        ),
        (
            "fixtures/leaky_data_lake/README.md",
            (
                (
                    "All 27 Trivy and Checkov findings lie on that chain: 9 on the role by its "
                    "own name, 18 through the Name tag of a resource (`name_tag`, confidence 0.5)"
                ),
                "Prowler's `name` field differs in meaning",
            ),
        ),
        ("CLAUDE.md", ("## Name tag links", "| name_tag | 0.5 | 7d |")),
        ("CHANGELOG.md", ("`tests/test_name_tag_bridge.py`",)),
    ],
)
def test_docs_describe_the_link(doc: str, claims: tuple[str, ...]) -> None:
    text = " ".join((REPO_ROOT / doc).read_text(encoding="utf-8").split())
    assert [claim for claim in claims if claim not in text] == []
