from __future__ import annotations

import json
import re
from pathlib import Path

from ascc.schema.identity import RefScheme, Resolution, ResourceRef, resolve
from ascc.schema.models import Finding, Resource, ScanRun
from ascc.schema.taxonomy import Category, Severity

from .base import ScannerParser

_CHECK_CATEGORY: dict[str, Category] = {
    "CKV_AWS_20": Category.PUBLIC_ACCESS,
    "CKV_AWS_19": Category.ENCRYPTION_AT_REST,
    "CKV_AWS_18": Category.LOGGING_DISABLED,
    "CKV_AWS_40": Category.EXCESSIVE_PRIVILEGE,
    # Real open-source Checkov IDs (3.3.30; runbook O48). Every ID of
    # fixtures/leaky_data_lake_real is here or in UNCATEGORIZED_BY_DESIGN.
    "CKV_AWS_24": Category.NETWORK_EXPOSURE,
    "CKV_AWS_88": Category.NETWORK_EXPOSURE,
    "CKV2_AWS_6": Category.PUBLIC_ACCESS,
    "CKV_AWS_54": Category.PUBLIC_ACCESS,
    "CKV_AWS_56": Category.PUBLIC_ACCESS,
    "CKV_AWS_145": Category.ENCRYPTION_AT_REST,
    "CKV2_AWS_40": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_286": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_287": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_288": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_289": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_290": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_355": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_62": Category.EXCESSIVE_PRIVILEGE,
    "CKV_AWS_63": Category.EXCESSIVE_PRIVILEGE,
}

# Real Checkov IDs that no category describes (lifecycle, event
# notifications, monitoring, EBS optimisation, replication, versioning): they
# stay UNCATEGORIZED on purpose (CLAUDE.md, "Contracts"; runbook O48).
UNCATEGORIZED_BY_DESIGN: frozenset[str] = frozenset(
    {"CKV2_AWS_61", "CKV2_AWS_62", "CKV_AWS_126", "CKV_AWS_135", "CKV_AWS_144", "CKV_AWS_21"}
)

# Settings of a role or a bucket that Terraform declares as resources of their
# own, by the line that names the parent (CLAUDE.md, "Contracts"; runbook O93b).
# Only types seen in real output, and only a direct reference: a literal, a
# variable or a computed index does not say which resource it is.
_INDEX = r"""(?:\[(?:\d+|"[^"\]]+")\])?"""
_PARENT_REFERENCE: dict[str, re.Pattern[str]] = {
    child: re.compile(rf"\s*{argument}\s*=\s*({parent}\.[\w-]+{_INDEX})\.(?:{names})\s*(?:#.*)?$")
    for child, argument, parent, names in (
        ("aws_iam_role_policy", "role", "aws_iam_role", "id|name"),
        ("aws_s3_bucket_public_access_block", "bucket", "aws_s3_bucket", "id|bucket"),
    )
}


def _parent_address(address: str, code_block: object) -> str | None:
    """Terraform address of the one parent a child resource's code names."""
    pattern = _PARENT_REFERENCE.get(address.split(".", 1)[0])
    if pattern is None or not isinstance(code_block, list):
        return None
    lines = (row[-1] for row in code_block if isinstance(row, list) and row)
    matches = (pattern.match(line) for line in lines if isinstance(line, str))
    parents = {match[1] for match in matches if match}
    return min(parents) if len(parents) == 1 else None


class CheckovParser(ScannerParser):
    @property
    def scanner_name(self) -> str:
        return "checkov"

    @classmethod
    def sniff(cls, data: dict | list) -> bool:
        return isinstance(data, dict) and "check_type" in data and "results" in data

    def parse(self, path: str | Path) -> ScanRun:
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        resources: dict[str, Resource] = {}
        findings = [
            self._finding(check, resources)
            for check in data.get("results", {}).get("failed_checks", [])
        ]
        return ScanRun(scanner=self.scanner_name, findings=findings, resources=resources)

    def _finding(self, check: dict, resources: dict[str, Resource]) -> Finding:
        rule_id = check["check_id"]
        resource_ids: list[str] = []
        resolutions: list[Resolution] = []
        # Open-source Checkov leaves resource_address null; the Terraform
        # address is then in resource (CLAUDE.md, Contracts).
        address = check.get("resource_address") or check.get("resource")
        if address:
            address = _parent_address(address, check.get("code_block")) or address
            ref = ResourceRef(scheme=RefScheme.TERRAFORM, value=address, scanner=self.scanner_name)
            resolution = resolve(ref)
            if resolution is not None:
                resource_ids.append(str(resolution.key))
                resolutions.append(resolution)
                self._record_resource(resources, ref, resolution)
        return Finding(
            scanner=self.scanner_name,
            rule_id=rule_id,
            category=_CHECK_CATEGORY.get(rule_id, Category.UNCATEGORIZED),
            severity=Severity.from_severity_string(check["severity"]),
            title=check["check_name"],
            resource_ids=resource_ids,
            resolutions=resolutions,
            cve=None,
            raw=check,
        )

    def _record_resource(
        self, resources: dict[str, Resource], ref: ResourceRef, resolution: Resolution
    ) -> None:
        key_str = str(resolution.key)
        existing = resources.get(key_str)
        if existing is None:
            resources[key_str] = Resource(key=resolution.key, refs=[ref], resolutions=[resolution])
            return
        existing.refs.append(ref)
        existing.resolutions.append(resolution)
