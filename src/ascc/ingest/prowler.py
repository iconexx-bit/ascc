from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from ascc.schema.identity import (
    ARN_RE,
    IdentityClass,
    MatchKey,
    RefScheme,
    Resolution,
    ResourceRef,
    resolve,
)
from ascc.schema.models import BridgeFact, Finding, Resource, ScanRun
from ascc.schema.taxonomy import Category, Severity

from .base import ScannerParser

_EVENT_CATEGORY: dict[str, Category] = {
    "s3_bucket_level_public_access_block": Category.PUBLIC_ACCESS,
    "s3_bucket_default_encryption": Category.ENCRYPTION_AT_REST,
    "s3_bucket_server_access_logging_enabled": Category.LOGGING_DISABLED,
    "iam_inline_policy_no_administrative_privileges": Category.EXCESSIVE_PRIVILEGE,
    "ec2_securitygroup_allow_ingress_from_internet_to_port_22": Category.NETWORK_EXPOSURE,
    "ec2_instance_public_ip": Category.NETWORK_EXPOSURE,
    # Current Prowler IDs (real output, 5.46; runbook O48). Every ID of
    # fixtures/leaky_data_lake_real is here or in UNCATEGORIZED_BY_DESIGN.
    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22": Category.NETWORK_EXPOSURE,
    "ec2_instance_port_ssh_exposed_to_internet": Category.NETWORK_EXPOSURE,
    "ec2_securitygroup_allow_ingress_from_internet_to_any_port": Category.NETWORK_EXPOSURE,
    "ec2_networkacl_allow_ingress_any_port": Category.NETWORK_EXPOSURE,
    "ec2_networkacl_allow_ingress_tcp_port_22": Category.NETWORK_EXPOSURE,
    "ec2_networkacl_allow_ingress_tcp_port_3389": Category.NETWORK_EXPOSURE,
    "ec2_instance_internet_facing_with_instance_profile": Category.NETWORK_EXPOSURE,
    "s3_account_level_public_access_blocks": Category.PUBLIC_ACCESS,
    "ec2_ebs_snapshot_account_block_public_access": Category.PUBLIC_ACCESS,
    "ec2_ebs_default_encryption": Category.ENCRYPTION_AT_REST,
    "s3_bucket_kms_encryption": Category.ENCRYPTION_AT_REST,
    "iam_aws_attached_policy_no_administrative_privileges": Category.EXCESSIVE_PRIVILEGE,
    "iam_inline_policy_allows_privilege_escalation": Category.EXCESSIVE_PRIVILEGE,
    "iam_inline_policy_no_full_access_to_cloudtrail": Category.EXCESSIVE_PRIVILEGE,
    "iam_inline_policy_no_full_access_to_kms": Category.EXCESSIVE_PRIVILEGE,
    "iam_inline_policy_no_wildcard_marketplace_subscribe": Category.EXCESSIVE_PRIVILEGE,
}

# Real Prowler IDs that no category describes: they stay UNCATEGORIZED on
# purpose (CLAUDE.md, "Contracts"; runbook O48). tests/test_category_coverage.py
# stops on a real ID that is neither here nor in _EVENT_CATEGORY.
UNCATEGORIZED_BY_DESIGN: frozenset[str] = frozenset(
    {
        # Backups, snapshots, versioning, replication, lifecycle, Object Lock.
        "ec2_ebs_volume_protected_by_backup_plan",
        "ec2_ebs_volume_snapshots_exists",
        "s3_bucket_cross_region_replication",
        "s3_bucket_lifecycle_enabled",
        "s3_bucket_no_mfa_delete",
        "s3_bucket_object_lock",
        "s3_bucket_object_versioning",
        "s3_bucket_event_notifications_enabled",
        # Account password policy and root credentials.
        "iam_password_policy_expires_passwords_within_90_days_or_less",
        "iam_password_policy_lowercase",
        "iam_password_policy_minimum_length_14",
        "iam_password_policy_number",
        "iam_password_policy_reuse_24",
        "iam_password_policy_symbol",
        "iam_password_policy_uppercase",
        "iam_root_credentials_management_enabled",
        # Roles that should exist, unused access, confused deputy.
        "iam_securityaudit_role_created",
        "iam_support_role_created",
        "iam_role_access_not_stale_to_bedrock",
        "iam_role_cross_service_confused_deputy_prevention",
        # Instance metadata, monitoring, default security group, transport.
        "ec2_instance_account_imdsv2_enabled",
        "ec2_instance_detailed_monitoring_enabled",
        "ec2_securitygroup_default_restrict_traffic",
        "s3_bucket_secure_transport_policy",
    }
)

_PROWLER_TYPE_TO_TF_TYPE: dict[str, str] = {
    "AwsS3Bucket": "aws_s3_bucket",
    "AwsEc2Instance": "aws_instance",
    "AwsIamRole": "aws_iam_role",
    "AwsEc2SecurityGroup": "aws_security_group",
}

# Types whose Name tag stands for the resource. An IAM role is not one of them:
# its ARN carries its real name, and access is read per role.
_NAME_TAG_TYPES = frozenset({"AwsEc2Instance", "AwsEc2SecurityGroup", "AwsS3Bucket"})
# EC2 lists an instance for a while after it is gone; its name may be in use again.
_GONE_STATES = frozenset({"shutting-down", "terminated"})


def _parse_timestamp(raw: float | str) -> datetime:
    # Current OCSF output carries epoch seconds; older output and the
    # synthetic fixture an ISO 8601 string.
    if isinstance(raw, bool):
        raise TypeError("created_time must be epoch seconds or an ISO 8601 string")
    if isinstance(raw, int | float):
        return datetime.fromtimestamp(raw, tz=UTC)
    return datetime.fromisoformat(raw)


def _account_of(entry: dict) -> str | None:
    cloud = entry.get("cloud")
    account = cloud.get("account") if isinstance(cloud, dict) else None
    uid = account.get("uid") if isinstance(account, dict) else None
    return uid if isinstance(uid, str) and uid else None


def _account_scope(uid: str, name: object) -> Resolution | None:
    """A check of an account-wide setting names the account, not a resource.

    Prowler gives such a check a pseudo-ARN in the account (`...:account`,
    `...:root`, `...:password-policy`, a bare `...:volume`) and the account ID
    as the name. An ARN with an account ID whose resource part has no "/" and
    no ":", and that is `account` or `root` or carries that account ID as its
    name, resolves to aws:<service>:account:<account ID of the ARN>
    (CLAUDE.md, "Contracts"; runbook O50). An SNS topic or an S3 bucket keeps
    its type.
    """
    m = ARN_RE.match(uid)
    if m is None or not m["account"]:
        return None
    tail = m["tail"]
    if "/" in tail or ":" in tail:
        return None
    if tail not in ("account", "root") and name != m["account"]:
        return None
    return Resolution(
        key=MatchKey(m["partition"] or "aws", m["service"], "account", m["account"]),
        confidence=1.0,
        method="arn_parse",
        identity_class=IdentityClass.NATURAL_NAME,
    )


def _tags_dict(tags: list[dict[str, str]]) -> dict[str, str]:
    return {tag["key"]: tag["value"] for tag in tags}


def _resource_tags(resource_data: dict) -> dict[str, str]:
    # Synthetic fixture: resources[].tags as [{key, value}]. Current OCSF:
    # resources[].tags is absent or null, tags are data.metadata.tags as
    # [{Key, Value}] (CLAUDE.md, "Graph and chains (A2)").
    tags = _tags_dict(resource_data.get("tags") or [])
    data = resource_data.get("data")
    metadata = data.get("metadata") if isinstance(data, dict) else None
    for tag in (metadata.get("tags") if isinstance(metadata, dict) else None) or ():
        if (
            isinstance(tag, dict)
            and isinstance(tag.get("Key"), str)
            and isinstance(tag.get("Value"), str)
        ):
            tags.setdefault(tag["Key"], tag["Value"])
    return tags


def _name_tag_key(resource_data: dict) -> MatchKey | None:
    """The key another scanner builds from this resource's Name tag. Reads
    passed checks too, so a record in an unknown shape has no name; it is not
    an error."""
    data = resource_data.get("data")
    metadata = data.get("metadata") if isinstance(data, dict) else None
    metadata = metadata if isinstance(metadata, dict) else {}
    if metadata.get("state") in _GONE_STATES:
        return None
    tags = [
        (tag.get("key", tag.get("Key")), tag.get("value", tag.get("Value")))
        for field in (resource_data.get("tags"), metadata.get("tags"))
        if isinstance(field, list)
        for tag in field
        if isinstance(tag, dict)
    ]
    name = next((v.strip() for k, v in tags if k == "Name" and isinstance(v, str)), "")
    if not name:
        return None
    tf_type = _PROWLER_TYPE_TO_TF_TYPE[resource_data["type"]]
    named = resolve(ResourceRef(RefScheme.TERRAFORM, f"{tf_type}.{name}", "prowler"))
    return named.key if named else None


class ProwlerParser(ScannerParser):
    @property
    def scanner_name(self) -> str:
        return "prowler"

    @classmethod
    def sniff(cls, data: dict | list) -> bool:
        return (
            isinstance(data, list)
            and bool(data)
            and isinstance(data[0], dict)
            and "finding_info" in data[0]
            and "status_code" in data[0]
        )

    def parse(self, path: str | Path) -> ScanRun:
        path = Path(path)
        entries = json.loads(path.read_text(encoding="utf-8"))
        started_at = min(_parse_timestamp(e["finding_info"]["created_time"]) for e in entries)
        resources: dict[str, Resource] = {}
        bridge_facts: list[BridgeFact] = []
        findings = [
            self._finding(entry, resources, bridge_facts)
            for entry in entries
            if entry["status_code"] == "FAIL"
        ]
        live_names = self._live_names(entries)
        self._record_name_tags(bridge_facts, live_names, resources)
        return ScanRun(
            scanner=self.scanner_name,
            started_at=started_at,
            findings=findings,
            resources=resources,
            bridge_facts=bridge_facts,
            live_names=live_names,
        )

    def _live_names(self, entries: list[dict]) -> dict[MatchKey, MatchKey | None]:
        """Every resource of a named type, whatever the result of the check: a
        resource with no failed check carries its name all the same."""
        live: dict[MatchKey, MatchKey | None] = {}
        for entry in entries:
            for resource_data in entry.get("resources") or ():
                if not isinstance(resource_data, dict):
                    continue
                uid = resource_data.get("uid")
                if resource_data.get("type") not in _NAME_TAG_TYPES or not isinstance(uid, str):
                    continue
                if _account_scope(uid, resource_data.get("name")):
                    continue
                own = resolve(ResourceRef(RefScheme.ARN, uid, self.scanner_name))
                if own is not None:
                    live[own.key] = _name_tag_key(resource_data) or live.get(own.key)
        return live

    def _record_name_tags(
        self,
        bridge_facts: list[BridgeFact],
        live_names: dict[MatchKey, MatchKey | None],
        resources: dict[str, Resource],
    ) -> None:
        """One fact per resource with a finding. correlate/names.py decides
        which of them become links (CLAUDE.md, "Name tag links")."""
        known = {(fact.left, fact.right) for fact in bridge_facts}
        for owner, name in live_names.items():
            resource = resources.get(str(owner))
            if name is None or name == owner or resource is None:
                continue
            fact = BridgeFact(
                left=owner,
                right=name,
                method="name_tag",
                confidence=0.5,
                source=self.scanner_name,
                evidence=f"{resource.refs[0].value} tag:Name={resource.tags.get('Name', name.identifier)}",
            )
            if (fact.left, fact.right) not in known:
                bridge_facts.append(fact)

    def _finding(
        self, entry: dict, resources: dict[str, Resource], bridge_facts: list[BridgeFact]
    ) -> Finding:
        rule_id = entry["metadata"]["event_code"]
        account = _account_of(entry)
        resource_ids: list[str] = []
        resolutions: list[Resolution] = []
        for resource_data in entry["resources"]:
            ref = ResourceRef(
                scheme=RefScheme.ARN, value=resource_data["uid"], scanner=self.scanner_name
            )
            resolution = _account_scope(resource_data["uid"], resource_data.get("name"))
            if resolution is None:
                resolution = resolve(ref)
            if resolution is None:
                continue
            resource_ids.append(str(resolution.key))
            resolutions.append(resolution)
            self._record_resource(resources, resolution, ref, resource_data)
            self._record_bridge_fact(bridge_facts, resolution, resource_data, account)
        return Finding(
            scanner=self.scanner_name,
            rule_id=rule_id,
            category=_EVENT_CATEGORY.get(rule_id, Category.UNCATEGORIZED),
            severity=Severity.from_ocsf(entry["severity_id"]),
            title=entry["finding_info"]["title"],
            resource_ids=resource_ids,
            resolutions=resolutions,
            cve=None,
            raw=entry,
        )

    def _record_resource(
        self,
        resources: dict[str, Resource],
        resolution: Resolution,
        ref: ResourceRef,
        resource_data: dict,
    ) -> None:
        key_str = str(resolution.key)
        tags = _resource_tags(resource_data)
        existing = resources.get(key_str)
        if existing is None:
            resources[key_str] = Resource(
                key=resolution.key,
                refs=[ref],
                resolutions=[resolution],
                tags=tags,
            )
            return
        existing.refs.append(ref)
        existing.resolutions.append(resolution)
        existing.tags.update(tags)

    def _record_bridge_fact(
        self,
        bridge_facts: list[BridgeFact],
        uid_resolution: Resolution,
        resource_data: dict,
        account: str | None = None,
    ) -> None:
        """uid и name наблюдены Prowler в одной записи resources[] — это
        свидетельство, что оба идентификатора называют один ресурс.

        ResourceRef(scheme=TERRAFORM, ...) здесь собран из name, который
        дал Prowler, а не из настоящего Terraform — Prowler никакого
        Terraform не видел. Это зонд: "какой ключ построил бы Trivy из
        этого имени", нужен только ради .key для сравнения с
        uid_resolution.key. Сам name_resolution (объект Resolution)
        никуда не сохраняется — ни в Finding.resolutions, ни в Resource.
        """
        name = resource_data.get("name")
        tf_type = _PROWLER_TYPE_TO_TF_TYPE.get(resource_data.get("type", ""))
        if not name or tf_type is None:
            return
        if name == account:
            # Account-wide checks carry the account ID as the name: it names
            # the account, not a second identifier of the resource (O50).
            return
        name_ref = ResourceRef(
            scheme=RefScheme.TERRAFORM, value=f"{tf_type}.{name}", scanner=self.scanner_name
        )
        name_resolution = resolve(name_ref)
        if name_resolution is None or name_resolution.key == uid_resolution.key:
            return
        fact = BridgeFact(
            left=uid_resolution.key,
            right=name_resolution.key,
            method="observed_together",
            confidence=0.95,
            source=self.scanner_name,
            evidence=f"{resource_data['uid']} name={name}",
        )
        if fact not in bridge_facts:
            bridge_facts.append(fact)
