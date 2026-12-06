"""Every check ID of the real output has a category, or is excluded on purpose (O48).

On the sanitised real output (fixtures/leaky_data_lake_real) 38 of 43 Prowler
IDs, 21 of 22 Checkov IDs and 4 of 5 Trivy IDs fell to UNCATEGORIZED without a
word, so a security group open to the Internet that Prowler names
differently from the fixture was no chain entry. Each parser now maps the real
IDs that fit an existing category (operator decision 2026-12-06: K1, Trivy
included) and lists the rest in its UNCATEGORIZED_BY_DESIGN: settings no
category describes (backups, versioning, password policy, monitoring). An ID
that is in neither stops this test, so a new scanner ID cannot slip into
UNCATEGORIZED unseen.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ascc.ingest import checkov, prowler, trivy
from ascc.schema.taxonomy import Category

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL = REPO_ROOT / "fixtures" / "leaky_data_lake_real"
NE, PA, EN, EP, LG = (
    Category.NETWORK_EXPOSURE,
    Category.PUBLIC_ACCESS,
    Category.ENCRYPTION_AT_REST,
    Category.EXCESSIVE_PRIVILEGE,
    Category.LOGGING_DISABLED,
)
SCANNERS = {
    "prowler": (prowler, prowler.ProwlerParser, ("prowler.json",)),
    "checkov": (checkov, checkov.CheckovParser, ("checkov.json",)),
    "trivy": (trivy, trivy.TrivyParser, ("trivy-config.json", "trivy-rootfs.json")),
}
DECIDED = {
    "prowler": {
        "ec2_securitygroup_allow_ingress_from_internet_to_any_port": NE,
        "ec2_networkacl_allow_ingress_any_port": NE,
        "ec2_networkacl_allow_ingress_tcp_port_22": NE,
        "ec2_networkacl_allow_ingress_tcp_port_3389": NE,
        "ec2_instance_internet_facing_with_instance_profile": NE,
        "s3_account_level_public_access_blocks": PA,
        "ec2_ebs_snapshot_account_block_public_access": PA,
        "ec2_ebs_default_encryption": EN,
        "s3_bucket_kms_encryption": EN,
        "iam_aws_attached_policy_no_administrative_privileges": EP,
        "iam_inline_policy_allows_privilege_escalation": EP,
        "iam_inline_policy_no_full_access_to_cloudtrail": EP,
        "iam_inline_policy_no_full_access_to_kms": EP,
        "iam_inline_policy_no_wildcard_marketplace_subscribe": EP,
    },
    "checkov": {
        "CKV_AWS_24": NE,
        "CKV_AWS_88": NE,
        "CKV2_AWS_6": PA,
        "CKV_AWS_54": PA,
        "CKV_AWS_56": PA,
        "CKV_AWS_145": EN,
        "CKV2_AWS_40": EP,
        "CKV_AWS_286": EP,
        "CKV_AWS_287": EP,
        "CKV_AWS_288": EP,
        "CKV_AWS_289": EP,
        "CKV_AWS_290": EP,
        "CKV_AWS_355": EP,
        "CKV_AWS_62": EP,
        "CKV_AWS_63": EP,
    },
    "trivy": {"AWS-0132": EN, "AWS-0089": LG},
}


def _real(name: str) -> dict[str, Category]:
    _, parser, files = SCANNERS[name]
    return {f.rule_id: f.category for file in files for f in parser().parse(REAL / file).findings}


def _excluded(name: str) -> frozenset[str]:
    return getattr(SCANNERS[name][0], "UNCATEGORIZED_BY_DESIGN", frozenset())


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_every_real_check_id_has_a_category_or_is_excluded(name: str) -> None:
    real = _real(name)
    uncategorized = {rule for rule, cat in real.items() if cat is Category.UNCATEGORIZED}
    assert uncategorized == _excluded(name)


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_real_check_ids_carry_the_decided_category(name: str) -> None:
    real = _real(name)
    assert {rule: real.get(rule) for rule in DECIDED[name]} == DECIDED[name]


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_no_check_id_is_both_mapped_and_excluded(name: str) -> None:
    module = SCANNERS[name][0]
    table = next(v for k, v in vars(module).items() if k.endswith("_CATEGORY"))
    assert not set(table) & _excluded(name)


def test_contract_is_written_down() -> None:
    text = " ".join((REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8").split())
    assert (
        "Every check ID in fixtures/leaky_data_lake_real has a category or is listed in "
        "its parser's UNCATEGORIZED_BY_DESIGN"
    ) in text
