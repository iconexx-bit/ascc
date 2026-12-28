"""The graph says which policy limits it did not evaluate (runbook O155).

A role's access was read from one inline document with Action "*" and Resource
"*", and nothing else. A Deny next to it, a Condition or a permissions boundary
left the edge as it was, so a path that does not exist looked like one that
does; `s3:*` or an attached AdministratorAccess drew nothing, and "Attack
chains: 0" looked like a clean result. ASCC is still no policy evaluator: it
recognises full access and full denial, and names everything in between.

Every case changes one condition in the real Prowler output.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from ascc.correlate.graph import Chain, Edge, Graph, build_graph, find_chains
from ascc.correlate.run import CorrelationRun, correlate
from ascc.export.sarif import graph_properties
from ascc.ingest.prowler import ProwlerParser

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL = REPO_ROOT / "fixtures" / "leaky_data_lake_real" / "prowler.json"
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "111122223333"
ROLE_NAME = "datalake-etl-role"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
ROLE = f"aws:iam:role:{ROLE_NAME}"
BUCKET_ARN = f"arn:aws:s3:::datalake-raw-{ACCOUNT}"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
SSM_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
FULL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
BOUNDARY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/etl-boundary"
OUTSIDE_ENDPOINT = {"StringNotEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}
PLAIN_HTTP = {"Bool": {"aws:SecureTransport": "false"}}


def _entries() -> list[dict]:
    return json.loads(REAL.read_text(encoding="utf-8"))


def _resources(entries: list[dict]) -> Iterator[tuple[dict, dict]]:
    for entry in entries:
        for resource in entry["resources"]:
            yield resource, resource["data"].get("metadata") or {}


def _is_inline(entry: dict) -> bool:
    return any(
        resource["type"] == "AwsIamPolicy" and metadata.get("type") == "Inline"
        for resource, metadata in _resources([entry])
    )


def _policy(*statements: dict) -> list[dict]:
    """The role's inline policy holds these statements."""
    entries = _entries()
    for resource, metadata in _resources(entries):
        if resource["type"] == "AwsIamPolicy" and metadata.get("type") == "Inline":
            metadata["document"] = {
                "Version": "2012-10-17",
                "Statement": copy.deepcopy(list(statements)),
            }
    return entries


def _role(entries: list[dict], **fields: object) -> list[dict]:
    """The role's own record carries these fields."""
    changed = 0
    for resource, metadata in _resources(entries):
        if resource["type"] == "AwsIamRole" and resource["uid"] == ROLE_ARN:
            metadata.update(fields)
            changed += 1
    assert changed
    return entries


def _without_inline() -> list[dict]:
    """The role has no inline policy: neither the document nor its name."""
    return _role([e for e in _entries() if not _is_inline(e)], inline_policies=[])


def _bucket(policy: object) -> list[dict]:
    entries = _entries()
    for resource, metadata in _resources(entries):
        if resource["uid"] == BUCKET_ARN:
            metadata["policy"] = policy
    return entries


def _inline_of_another_role(old: str, new: str) -> list[dict]:
    """The inline `*/*` findings, moved to a role that differs in one part."""
    return json.loads(json.dumps([e for e in _entries() if _is_inline(e)]).replace(old, new))


def _run(entries: list[dict], tmp_path: Path) -> CorrelationRun:
    path = tmp_path / "prowler.json"
    path.write_text(json.dumps(entries), encoding="utf-8")
    return correlate([ProwlerParser().parse(path)])


def _graph(entries: list[dict], tmp_path: Path) -> Graph:
    return build_graph(_run(entries, tmp_path))


def _chains(entries: list[dict], tmp_path: Path) -> tuple[Chain, ...]:
    return find_chains(_graph(entries, tmp_path))


def _access(entries: list[dict], tmp_path: Path) -> Edge:
    """The edge from the ETL role to the bucket."""
    [edge] = [
        e for e in _graph(entries, tmp_path).edges if e.kind == "can_access" and str(e.src) == ROLE
    ]
    return edge


def _cli(entries: list[dict], tmp_path: Path) -> str:
    inputs = tmp_path / "in"
    inputs.mkdir()
    (inputs / "prowler.json").write_text(json.dumps(entries), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "ascc", "correlate", "--input", str(inputs)],
        cwd=REPO_ROOT,
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return proc.stdout


# --- Full access, full denial -------------------------------------------------


@pytest.mark.parametrize("action", ["*", "s3:*", "S3:*", "*:*", ["*", "s3:*"], ["ec2:*", "s3:*"]])
def test_full_access_draws_the_chain(action: object, tmp_path: Path) -> None:
    assert len(_chains(_policy({**FULL, "Action": action}), tmp_path)) == 1


@pytest.mark.parametrize("action", ["*", "s3:*"])
def test_an_explicit_deny_in_the_same_policy_draws_no_edge(action: str, tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Action": action, "Resource": "*"}
    assert _chains(_policy(FULL, deny), tmp_path) == ()


def test_an_explicit_deny_in_another_policy_of_the_role_draws_no_edge(tmp_path: Path) -> None:
    entries = _entries()
    denying = copy.deepcopy([e for e in entries if _is_inline(e)][:1])
    for _, metadata in _resources(denying):
        metadata["name"] = "guardrail"
        metadata["document"]["Statement"] = [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]
    assert _chains(entries + denying, tmp_path) == ()


def test_a_deny_for_another_service_changes_nothing(tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Action": ["ec2:*", "iam:PassRole"], "Resource": "*"}
    edge = _access(_policy(FULL, deny), tmp_path)
    assert dict(edge.properties)["deny_check"] == "not_observed"


def test_an_attached_administrator_access_draws_the_chain(tmp_path: Path) -> None:
    """Its ARN is enough: the run does not carry the policy's document."""
    attached = [{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}]
    entries = _role(_without_inline(), attached_policies=attached)
    entries = [e for e in entries if not any(r["uid"] == ADMIN_ARN for r in e["resources"])]
    assert len(_chains(entries, tmp_path)) == 1


def test_an_attached_policy_is_read_by_its_arn(tmp_path: Path) -> None:
    """A customer policy: only its own document, found by ARN, says `*/*`."""
    arn = f"arn:aws:iam::{ACCOUNT}:policy/etl-admin"
    attached = [{"PolicyName": "etl-admin", "PolicyArn": arn}]
    entries = _role(_without_inline(), attached_policies=attached)
    renamed = 0
    for resource, metadata in _resources(entries):
        if resource["uid"] == ADMIN_ARN:
            resource["uid"] = metadata["arn"] = arn
            metadata["type"] = "Custom"
            renamed += 1
    assert renamed == 1
    assert _access(entries, tmp_path).evidence == (
        f"{ROLE_ARN} attached_policy={arn} actions=* resources=*"
    )


# --- In between: the edge stays and names the limit ---------------------------


def _limits(edge: Edge) -> tuple[object, object]:
    properties = dict(edge.properties)
    return properties["deny_check"], properties.get("unevaluated_limits")


def test_a_condition_is_named(tmp_path: Path) -> None:
    only_one_ip = {"IpAddress": {"aws:SourceIp": "192.0.2.1/32"}}
    edge = _access(_policy({**FULL, "Condition": only_one_ip}), tmp_path)
    assert _limits(edge) == ("present_not_evaluated", ("condition",))


def test_an_unconditional_allow_next_to_a_condition_is_no_limit(tmp_path: Path) -> None:
    conditional = {**FULL, "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}
    assert _limits(_access(_policy(conditional, FULL), tmp_path)) == ("not_observed", None)


@pytest.mark.parametrize(
    "deny",
    [
        {"Action": "s3:GetObject", "Resource": f"{BUCKET_ARN}/private/*"},
        {"Action": "s3:*", "Resource": "arn:aws:s3:::somewhere-else"},
        {"Action": "*", "Resource": "*", "Condition": OUTSIDE_ENDPOINT},
        {"NotAction": "sts:*", "Resource": "*", "Condition": OUTSIDE_ENDPOINT},
        *(
            {"Action": "s3:*", "Resource": "*", "Condition": condition}
            for condition in (
                {"Bool": {"aws:SecureTransport": "true"}},
                {"Null": {"aws:SecureTransport": "false"}},
                {"NumericGreaterThanEquals": {"s3:TlsVersion": "1.2"}},
                {"NumericLessThan": {"s3:TlsVersion": "2.0"}},
            )
        ),
    ],
    ids=[
        "one-prefix",
        "one-bucket",
        "conditional",
        "not-action",
        "https",
        "transport-key-present",
        "new-tls",
        "every-tls",
    ],
)
def test_a_partial_deny_is_named(deny: dict, tmp_path: Path) -> None:
    edge = _access(_policy(FULL, {"Effect": "Deny", **deny}), tmp_path)
    assert _limits(edge) == ("present_not_evaluated", ("deny_statement",))


def test_a_permissions_boundary_is_named(tmp_path: Path) -> None:
    boundary = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": SSM_ARN}
    edge = _access(_role(_entries(), permissions_boundary=boundary), tmp_path)
    assert _limits(edge) == ("present_not_evaluated", ("permissions_boundary",))


def test_a_deny_in_the_bucket_policy_is_named(tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": f"{BUCKET_ARN}/*"}
    edge = _access(_bucket({"Version": "2012-10-17", "Statement": [deny]}), tmp_path)
    assert _limits(edge) == ("present_not_evaluated", ("bucket_policy",))


def test_a_bucket_policy_without_a_deny_is_no_limit(tmp_path: Path) -> None:
    allow = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
    edge = _access(_bucket({"Version": "2012-10-17", "Statement": allow}), tmp_path)
    assert _limits(edge) == ("not_observed", None)


# --- A Deny that does not stop a read is no limit -------------------------------

HARMLESS_DENIES = {
    "delete": {"Action": ["s3:DeleteObject", "s3:DeleteBucket"]},
    "unencrypted-upload": {
        "Action": "s3:PutObject",
        "Condition": {"Null": {"s3:x-amz-server-side-encryption": "true"}},
    },
    "plain-http": {"Action": "s3:*", "Condition": PLAIN_HTTP},
    "plain-http-json-boolean": {
        "Action": "s3:*",
        "Condition": {"BoolIfExists": {"aws:SecureTransport": [False]}},
    },
    "old-tls": {"Action": "s3:*", "Condition": {"NumericLessThan": {"s3:TlsVersion": "1.2"}}},
    "plain-http-and-more": {"Action": "s3:*", "Condition": {**PLAIN_HTTP, **OUTSIDE_ENDPOINT}},
}


@pytest.mark.parametrize("deny", HARMLESS_DENIES.values(), ids=HARMLESS_DENIES)
def test_a_role_deny_that_stops_no_read_is_no_limit(deny: dict, tmp_path: Path) -> None:
    edge = _access(_policy(FULL, {"Effect": "Deny", "Resource": "*", **deny}), tmp_path)
    assert _limits(edge) == ("not_observed", None)


@pytest.mark.parametrize("deny", HARMLESS_DENIES.values(), ids=HARMLESS_DENIES)
def test_a_bucket_deny_that_stops_no_read_is_no_limit(deny: dict, tmp_path: Path) -> None:
    """The usual one asks for HTTPS or for encrypted uploads."""
    statement = {"Effect": "Deny", "Principal": "*", "Resource": f"{BUCKET_ARN}/*", **deny}
    edge = _access(_bucket({"Version": "2012-10-17", "Statement": [statement]}), tmp_path)
    assert _limits(edge) == ("not_observed", None)


@pytest.mark.parametrize(
    "deny",
    [{"Action": "s3:GetObject"}, {"Action": ["iam:*", "s3:Get*"]}, {"NotAction": "sts:*"}],
    ids=["get-object", "get-wildcard", "not-action"],
)
def test_an_unconditional_deny_of_reads_draws_no_edge(deny: dict, tmp_path: Path) -> None:
    entries = _policy(FULL, {"Effect": "Deny", "Resource": "*", **deny})
    assert _chains(entries, tmp_path) == ()


# --- A boundary whose document the run carries ----------------------------------


def _with_boundary(*statements: dict, entries: list[dict] | None = None) -> list[dict]:
    """The role has a boundary, and a finding on that policy carries its document."""
    boundary = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}
    entries = _role(_entries() if entries is None else entries, permissions_boundary=boundary)
    [record] = [e for e in entries if any(r["uid"] == ADMIN_ARN for r in e["resources"])]
    record = copy.deepcopy(record)
    for resource, metadata in _resources([record]):
        resource["uid"] = metadata["arn"] = BOUNDARY_ARN
        metadata["type"] = "Custom"
        metadata["document"] = {"Version": "2012-10-17", "Statement": list(statements)}
    return [*entries, record]


@pytest.mark.parametrize(
    "allow",
    [
        {"Action": "*"},
        {"Action": ["ec2:*", "s3:*"]},
        {"Action": "s3:GetObject"},
        {"NotAction": "iam:*"},
    ],
    ids=["everything", "service", "read", "not-action"],
)
def test_a_boundary_that_allows_reads_is_no_limit(allow: dict, tmp_path: Path) -> None:
    edge = _access(_with_boundary({"Effect": "Allow", "Resource": "*", **allow}), tmp_path)
    assert _limits(edge) == ("not_observed", None)
    assert "permissions_boundary" not in dict(edge.properties)["unobserved_layers"]


@pytest.mark.parametrize(
    ("boundary", "limits"),
    [
        (
            {"PermissionsBoundaryArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            ("not_observed", None),
        ),
        (
            {"PermissionsBoundaryType": "Policy"},
            ("present_not_evaluated", ("permissions_boundary",)),
        ),
    ],
    ids=["administrator-access", "no-arn"],
)
def test_a_boundary_is_known_by_its_arn(boundary: dict, limits: tuple, tmp_path: Path) -> None:
    """The run carries no document of AdministratorAccess."""
    entries = [e for e in _entries() if all(r["uid"] != ADMIN_ARN for r in e["resources"])]
    edge = _access(_role(entries, permissions_boundary=boundary), tmp_path)
    assert _limits(edge) == limits


@pytest.mark.parametrize(
    "statements",
    [
        [{"Effect": "Allow", "Action": ["ssm:*", "logs:*"], "Resource": "*"}],
        [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        [FULL, {"Effect": "Deny", "Action": "s3:*", "Resource": "*"}],
    ],
    ids=["other-services", "no-read", "deny"],
)
def test_a_boundary_without_reads_draws_no_edge(statements: list[dict], tmp_path: Path) -> None:
    graph = _graph(_with_boundary(*statements), tmp_path)
    assert (find_chains(graph), graph.unevaluated_roles) == ((), 0)


@pytest.mark.parametrize(
    "statements",
    [
        [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::etl-*"}],
        [{**FULL, "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-2"}}}],
        [FULL, {"Effect": "Deny", "Action": "s3:*", "Resource": f"{BUCKET_ARN}/*"}],
    ],
    ids=["scoped", "conditional", "partial-deny"],
)
def test_a_boundary_in_between_is_named(statements: list[dict], tmp_path: Path) -> None:
    edge = _access(_with_boundary(*statements), tmp_path)
    assert _limits(edge) == ("present_not_evaluated", ("permissions_boundary",))


def test_a_closed_boundary_settles_a_policy_in_between(tmp_path: Path) -> None:
    """`s3:Get*` alone is counted as not evaluated; behind this boundary it is settled."""
    logs_only = {"Effect": "Allow", "Action": "logs:*", "Resource": "*"}
    entries = _with_boundary(logs_only, entries=_policy({**FULL, "Action": "s3:Get*"}))
    assert _graph(entries, tmp_path).unevaluated_roles == 0


# --- Layers the run did carry are not called unobserved -----------------------


def _unobserved(entries: list[dict], tmp_path: Path) -> set[str]:
    return set(dict(_access(entries, tmp_path).properties)["unobserved_layers"])


def test_a_bucket_policy_that_was_read_is_observed(tmp_path: Path) -> None:
    """Prowler writes {} for "no policy" and null for a call that failed."""
    assert "bucket_policy" not in _unobserved(_bucket({}), tmp_path)


def test_a_bucket_policy_prowler_could_not_read_is_unobserved(tmp_path: Path) -> None:
    assert "bucket_policy" in _unobserved(_bucket(None), tmp_path)


def test_a_null_permissions_boundary_stays_unobserved(tmp_path: Path) -> None:
    """Prowler writes null both for "none" and for a failed GetRole call."""
    assert "permissions_boundary" in _unobserved(_entries(), tmp_path)


def test_a_named_policy_without_its_document_is_unobserved(tmp_path: Path) -> None:
    """The real role also has AmazonSSMManagedInstanceCore; the run has only its name."""
    assert "identity_policy" in _unobserved(_entries(), tmp_path)


# --- Not evaluated: no edge, but not silent -----------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        {"Action": ["s3:GetObject", "s3:ListBucket"], "Resource": [BUCKET_ARN, f"{BUCKET_ARN}/*"]},
        {"Action": "s3:Get*", "Resource": "*"},
        {"NotAction": "iam:*", "Resource": "*"},
        {"Action": "*", "NotResource": "arn:aws:s3:::somewhere-else"},
    ],
    ids=["one-bucket", "read-only", "not-action", "not-resource"],
)
def test_a_policy_in_between_is_counted(statement: dict, tmp_path: Path) -> None:
    entries = _role(_policy({"Effect": "Allow", **statement}), attached_policies=[])
    graph = _graph(entries, tmp_path)
    assert (find_chains(graph), graph.unevaluated_roles) == ((), 1)


def test_a_policy_known_only_by_name_is_counted(tmp_path: Path) -> None:
    """Prowler reports `s3:*` by no failed check, so only the role names it."""
    entries = _role([e for e in _entries() if not _is_inline(e)], attached_policies=[])
    assert _graph(entries, tmp_path).unevaluated_roles == 1


def test_a_role_without_its_own_record_is_counted(tmp_path: Path) -> None:
    """One harmless inline policy is known; the list of all its policies is not."""
    entries = _policy({**FULL, "Action": "ec2:*"})
    entries = [e for e in entries if not any(r["type"] == "AwsIamRole" for r in e["resources"])]
    assert _graph(entries, tmp_path).unevaluated_roles == 1


def test_a_role_without_policies_is_not_counted(tmp_path: Path) -> None:
    entries = _role(_without_inline(), attached_policies=[])
    assert _graph(entries, tmp_path).unevaluated_roles == 0


def test_a_policy_for_another_service_is_not_counted(tmp_path: Path) -> None:
    entries = _role(_policy({**FULL, "Action": "ec2:*"}), attached_policies=[])
    assert _graph(entries, tmp_path).unevaluated_roles == 0


def test_a_denied_role_is_not_counted(tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Action": "s3:*", "Resource": "*"}
    assert _graph(_policy(FULL, deny), tmp_path).unevaluated_roles == 0


def test_a_role_no_instance_assumes_is_not_counted(tmp_path: Path) -> None:
    entries = _policy({**FULL, "Action": "s3:Get*"})
    for _, metadata in _resources(entries):
        if "instance_profile" in metadata:
            metadata["instance_profile"] = None
    assert _graph(entries, tmp_path).unevaluated_roles == 0


# --- One node, several roles --------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [(ACCOUNT, OTHER_ACCOUNT), (ROLE_NAME, ROLE_NAME.replace("-", "_"))],
    ids=["another-account", "underscore"],
)
def test_access_of_another_role_with_the_same_key_draws_no_chain(
    old: str, new: str, tmp_path: Path
) -> None:
    entries = _without_inline() + _inline_of_another_role(old, new)
    graph = _graph(entries, tmp_path)
    assert (find_chains(graph), graph.ambiguous_principals) == ((), 1)


def _in_other_account(entries: list[dict]) -> list[dict]:
    return json.loads(json.dumps(entries).replace(ACCOUNT, OTHER_ACCOUNT))


def _without_instances(entries: list[dict]) -> list[dict]:
    return [e for e in entries if not any(r["type"] == "AwsEc2Instance" for r in e["resources"])]


@pytest.mark.parametrize("other", [_without_inline, _entries], ids=["harmless", "same-access"])
def test_a_second_role_no_instance_assumes_does_not_change_the_chain(
    other: Callable[[], list[dict]], tmp_path: Path
) -> None:
    """The other account has its own bucket; the instance's role does not reach it."""
    entries = _entries() + _in_other_account(_without_instances(other()))
    graph = _graph(entries, tmp_path)
    [chain] = find_chains(graph)
    assert str(chain.nodes[-1]) == f"aws:s3:bucket:datalake-raw-{ACCOUNT}"
    assert graph.ambiguous_principals == 0


def test_instances_of_two_accounts_with_one_role_name_draw_no_chain(tmp_path: Path) -> None:
    """One node would lead from an instance in one account to a bucket in the other."""
    graph = _graph(_entries() + _in_other_account(_entries()), tmp_path)
    assert (find_chains(graph), graph.ambiguous_principals) == ((), 1)
    assert [e for e in graph.edges if ROLE in (str(e.src), str(e.dst))] == []


def test_a_profile_never_assumes_a_role_with_another_name(tmp_path: Path) -> None:
    """Only `datalake_etl_role` is in the run; the profile says `datalake-etl-role`."""
    entries = [
        e
        for e in _entries()
        if not any(r["type"] in ("AwsIamRole", "AwsIamPolicy") for r in e["resources"])
    ]
    graph = _graph(entries + _inline_of_another_role(ROLE_NAME, "datalake_etl_role"), tmp_path)
    assert [e for e in graph.edges if e.kind == "assumes"] == []
    assert graph.dropped_edges > 0


def test_one_profile_does_not_vouch_for_another(tmp_path: Path) -> None:
    """A second instance names `datalake_etl_role`, which the run does not have."""
    entries = _entries()
    moved = 0
    for resource, metadata in _resources(entries):
        if resource["uid"].endswith(":instance/i-0c769bc09bb9140ea"):
            arn = f"arn:aws:iam::{ACCOUNT}:instance-profile/datalake_etl_role"
            metadata["instance_profile"] = {"Arn": arn}
            moved += 1
    graph = _graph(entries, tmp_path)
    assert moved and len([e for e in graph.edges if e.kind == "assumes"]) == 1


# --- Export and CLI -----------------------------------------------------------


def test_new_counts_reach_sarif_only_when_there_is_something_to_say(tmp_path: Path) -> None:
    names = {"unevaluated_roles", "ambiguous_principals"}
    clean = graph_properties(_run(_entries(), tmp_path))["graph_stats"]
    assert names.isdisjoint(clean)
    partial = _policy({**FULL, "Action": "s3:Get*"})
    assert graph_properties(_run(partial, tmp_path))["graph_stats"]["unevaluated_roles"] == 1
    two = _without_inline() + _inline_of_another_role(ACCOUNT, OTHER_ACCOUNT)
    assert graph_properties(_run(two, tmp_path))["graph_stats"]["ambiguous_principals"] == 1


def test_cli_does_not_show_an_unevaluated_role_as_a_clean_result(tmp_path: Path) -> None:
    out = _cli(_policy({**FULL, "Action": "s3:Get*"}), tmp_path)
    assert "Attack chains: 0\nRoles whose access was not evaluated: 1" in out


def test_cli_names_the_limits_on_a_chain(tmp_path: Path) -> None:
    boundary = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": SSM_ARN}
    out = _cli(_role(_entries(), permissions_boundary=boundary), tmp_path)
    assert "Limits found but not evaluated on 1 chain(s): permissions_boundary" in out


def test_cli_names_roles_it_cannot_tell_apart(tmp_path: Path) -> None:
    entries = _without_inline() + _inline_of_another_role(ACCOUNT, OTHER_ACCOUNT)
    assert "Roles that share one key, no edge drawn: 1" in _cli(entries, tmp_path)


def test_cli_names_references_that_match_nothing(tmp_path: Path) -> None:
    entries = _entries()
    for _, metadata in _resources(entries):
        if isinstance(metadata.get("instance_profile"), dict):
            metadata["instance_profile"]["Arn"] = (
                f"arn:aws:iam::{ACCOUNT}:instance-profile/etl-profile"
            )
    dropped = _graph(entries, tmp_path).dropped_edges
    assert f"References that match no resource: {dropped}" in _cli(entries, tmp_path)


def test_cli_adds_no_line_for_a_bucket_that_only_asks_for_https(tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"}
    out = _cli(_bucket({"Statement": [{**deny, "Condition": PLAIN_HTTP}]}), tmp_path)
    assert out.rstrip().endswith("Attack chains: 1 (longest 3 hops, confidence 0.6)")


def test_every_data_store_service_has_a_read_action() -> None:
    from ascc.correlate.policies import DATA_STORE_TYPES, READ_ACTION

    assert set(READ_ACTION) == {service for service, _ in DATA_STORE_TYPES}


def test_cli_adds_no_line_to_a_clean_run(tmp_path: Path) -> None:
    out = _cli(_entries(), tmp_path)
    assert out.rstrip().endswith("Attack chains: 1 (longest 3 hops, confidence 0.6)")


def test_contract_is_written_down() -> None:
    text = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    for claim in (
        "ASCC is not a policy evaluator (decision 2026-10-26)",
        '"present_not_evaluated"',
        "graph_stats.unevaluated_roles",
        "graph_stats.ambiguous_principals",
        "null stays unobserved",
        "A Deny that stops no read is no limit",
        "the boundary's document",
    ):
        assert claim in text, claim
