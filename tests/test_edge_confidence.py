"""The confidence of a can_access edge next to an unevaluated limit (runbook O156).

graph.LIMITED_ACCESS_CONFIDENCE is a measured figure: the share of public
policies next to which a read still works. docs/evidence/edge-confidence-*.json
hold the outcomes; the figure is computed from them here, so that the code and
the evidence cannot drift apart.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

import pytest
from test_graph_policy_limits import (
    BUCKET_ARN,
    FULL,
    OUTSIDE_ENDPOINT,
    _access,
    _bucket,
    _chains,
    _cli,
    _policy,
    _role,
    _with_boundary,
)

from ascc.correlate import graph

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = REPO_ROOT / "docs" / "evidence" / "edge-confidence-2026-12-28.json"
AWS = REPO_ROOT / "docs" / "evidence" / "edge-confidence-aws-2026-12-28.json"
METHOD = REPO_ROOT / "docs" / "evidence" / "edge-confidence.md"
LIMITS = {"bucket_policy", "condition", "deny_statement", "permissions_boundary"}
AWS_CASES = json.loads(AWS.read_text(encoding="utf-8"))["cases"]
DENY_FOR_SOME = {"Effect": "Deny", "Action": "s3:*", "Resource": f"{BUCKET_ARN}/private/*"}
DENY_OUTSIDE = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": f"{BUCKET_ARN}/*",
    "Condition": OUTSIDE_ENDPOINT,
}


@pytest.fixture(scope="module")
def ev() -> dict:
    return json.loads(EVIDENCE.read_text(encoding="utf-8"))


def _estimate(policies: list[dict]) -> tuple[int, float, float]:
    """(sources, allowed, value). One source counts once: the mean over its
    policies that differ in what limits a read. Value: (k + 1) / (n + 2)."""
    outcomes: dict[str, dict[tuple[str, str], list[bool]]] = defaultdict(lambda: defaultdict(list))
    for p in policies:
        outcomes[p["source"]][p["limit"], p["pattern"]].append(p["read"] == "Allowed")
    shares = [
        sum(sum(same) / len(same) for same in patterns.values()) / len(patterns)
        for patterns in outcomes.values()
    ]
    n, k = len(shares), sum(shares)
    return n, k, (k + 1) / (n + 2)


def _interval(n: int, k: float, steps: int = 20000) -> tuple[float, float]:
    """The middle 90% of Beta(k + 1, n - k + 1), the spread behind the value."""
    xs = [(i + 0.5) / steps for i in range(steps)]
    weights = [x**k * (1 - x) ** (n - k) for x in xs]
    total, seen, ends = sum(weights), 0.0, []
    for x, weight in zip(xs, weights, strict=True):
        before, seen = seen, seen + weight / total
        ends += [x for edge in (0.05, 0.95) if before < edge <= seen]
    return ends[0], ends[1]


def _counted(ev: dict) -> list[dict]:
    return [p for p in ev["policies"] if p["group"] == "counted"]


# --- The figure comes from the evidence ----------------------------------------


def test_the_figure_is_the_estimate_from_the_evidence(ev: dict) -> None:
    n, _, value = _estimate(_counted(ev))
    assert n >= 10
    assert round(value, 1) == graph.LIMITED_ACCESS_CONFIDENCE


def test_every_policy_can_be_looked_up(ev: dict) -> None:
    """Repository, commit and path are kept; the policy text is not copied."""
    assert {p["limit"] for p in ev["policies"]} == LIMITS
    assert {p["read"] for p in ev["policies"]} <= {
        "Allowed",
        "ExplicitlyDenied",
        "ImplicitlyDenied",
    }
    assert {p["repository"] for p in ev["policies"]} == set(ev["commits"])
    assert all(len(commit) == 40 for commit in ev["commits"].values())
    assert '"Statement"' not in EVIDENCE.read_text(encoding="utf-8")


def test_the_method_page_states_the_numbers_of_the_evidence(ev: dict) -> None:
    page = METHOD.read_text(encoding="utf-8")
    rows = {limit: [p for p in _counted(ev) if p["limit"] == limit] for limit in sorted(LIMITS)}
    for name, policies in {
        **{f"`{k}`": v for k, v in rows.items()},
        "**any**": _counted(ev),
    }.items():
        n, k, value = _estimate(policies)
        low, high = _interval(n, k)
        assert (
            f"| {name} | {len(policies)} | {n} | {value:.2f} | {low:.2f} to {high:.2f} |" in page
        ), name
    aside = len(ev["policies"]) - len(_counted(ev))
    assert f"{ev['repositories_searched']} public repositories" in page
    assert f"{aside} of the {len(ev['policies'])} policies" in page


# --- What the figure does ------------------------------------------------------

LIMITED = {
    "bucket_policy": lambda: _bucket({"Statement": [DENY_OUTSIDE]}),
    "condition": lambda: _policy({**FULL, "Condition": OUTSIDE_ENDPOINT}),
    "deny_statement": lambda: _policy(FULL, DENY_FOR_SOME),
    "permissions_boundary": lambda: _with_boundary({**FULL, "Condition": OUTSIDE_ENDPOINT}),
}


@pytest.mark.parametrize("limit", sorted(LIMITS))
def test_a_limit_lowers_the_edge_and_the_chain(limit: str, tmp_path: Path) -> None:
    entries = LIMITED[limit]()
    edge = _access(entries, tmp_path)
    assert dict(edge.properties)["unevaluated_limits"] == (limit,)
    assert (edge.method, edge.confidence) == ("policy_wildcard", graph.LIMITED_ACCESS_CONFIDENCE)
    [chain] = _chains(entries, tmp_path)
    expected = graph.EDGE_CONFIDENCE["profile_role_name"] * graph.LIMITED_ACCESS_CONFIDENCE
    assert chain.confidence == pytest.approx(expected)


def test_two_limits_count_once(tmp_path: Path) -> None:
    """The figure was measured for "a limit was found", not per limit."""
    boundary = {"PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/not-in-the-run"}
    entries = _role(_policy(FULL, DENY_FOR_SOME), permissions_boundary=boundary)
    edge = _access(entries, tmp_path)
    assert len(dict(edge.properties)["unevaluated_limits"]) == 2
    assert edge.confidence == graph.LIMITED_ACCESS_CONFIDENCE


def test_an_edge_without_a_limit_keeps_its_confidence(tmp_path: Path) -> None:
    assert (
        _access(_policy(FULL), tmp_path).confidence
        == graph.EDGE_CONFIDENCE["policy_wildcard"]
        == 1.0
    )


def test_cli_prints_the_lower_confidence(tmp_path: Path) -> None:
    out = _cli(LIMITED["bucket_policy"](), tmp_path)
    assert "Attack chains: 1 (longest 3 hops, confidence 0.36)" in out


# --- ascc against AWS's own policy simulator -----------------------------------


def _verdict(case: dict, tmp_path: Path) -> str:
    """What ascc makes of the case: open, closed or limited."""
    case = json.loads(json.dumps(case).replace("arn:aws:s3:::example-datalake", BUCKET_ARN))
    if "bucket" in case:
        assert case["role"] == [FULL]  # as in the real output _bucket() starts from
        entries = _bucket({"Statement": case["bucket"]})
    else:
        entries = _policy(*case["role"])
    if "boundary" in case:
        entries = _with_boundary(*case["boundary"], entries=entries)
    if not _chains(entries, tmp_path):
        return "closed"
    limits = dict(_access(entries, tmp_path).properties).get("unevaluated_limits")
    return "limited" if limits else "open"


@pytest.mark.parametrize("case", AWS_CASES, ids=[c["name"] for c in AWS_CASES])
def test_ascc_never_contradicts_aws(case: dict, tmp_path: Path) -> None:
    """Open means AWS allows the read, closed means it denies it. "limited" is
    the admitted gap: AWS says either, and the edge carries the lower figure."""
    verdict = _verdict(case, tmp_path)
    if case["context"].get("aws:SecureTransport") == "false":
        assert (verdict, case["aws"]) == ("open", "explicitDeny")  # the graph asks about HTTPS
    elif verdict != "limited":
        assert (verdict == "open") == (case["aws"] == "allowed")


def test_the_admitted_gap_does_not_grow(tmp_path: Path) -> None:
    """Without this a case could slide from closed to limited unnoticed."""
    verdicts = Counter(_verdict(case, tmp_path) for case in AWS_CASES)
    assert verdicts == {"open": 6, "closed": 4, "limited": 5}


def test_contract_is_written_down() -> None:
    flat = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    for phrase in (
        "graph.LIMITED_ACCESS_CONFIDENCE",
        "docs/evidence/edge-confidence.md",
        "tests/test_edge_confidence.py",
        "Several limits on one edge count once",
    ):
        assert phrase in flat, phrase
