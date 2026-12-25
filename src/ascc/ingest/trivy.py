from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path, PurePosixPath

from ascc.schema.identity import RefScheme, Resolution, ResourceRef, resolve
from ascc.schema.models import Finding, Resource, ScanRun
from ascc.schema.taxonomy import Category, Severity

from .base import ScannerParser

# Keyed without the "AVD-" prefix: Trivy 0.76 reports ID "AWS-NNNN" and no
# AVDID, older output AVDID "AVD-AWS-NNNN" (CLAUDE.md, Contracts).
_MISCONFIG_CATEGORY: dict[str, Category] = {
    "AWS-0028": Category.ENCRYPTION_AT_REST,
    "AWS-0107": Category.NETWORK_EXPOSURE,
    # Real Trivy IDs (0.76.1; runbook O48).
    "AWS-0089": Category.LOGGING_DISABLED,
    "AWS-0132": Category.ENCRYPTION_AT_REST,
}

# Real Trivy IDs that no category describes (versioning, egress): they stay
# UNCATEGORIZED on purpose (CLAUDE.md, "Contracts"; runbook O48).
UNCATEGORIZED_BY_DESIGN: frozenset[str] = frozenset({"AWS-0090", "AWS-0104"})

_FRACTIONAL_SECONDS_RE = re.compile(r"(\.\d{6})\d*Z$")


def _parse_timestamp(raw: str) -> datetime:
    trimmed = _FRACTIONAL_SECONDS_RE.sub(r"\1Z", raw)
    return datetime.fromisoformat(trimmed)


class TrivyParser(ScannerParser):
    @property
    def scanner_name(self) -> str:
        return "trivy"

    @classmethod
    def sniff(cls, data: dict | list) -> bool:
        return isinstance(data, dict) and "Results" in data and "ArtifactType" in data

    def parse(self, path: str | Path) -> ScanRun:
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        host = self._resolve_host(data)
        resources: dict[str, Resource] = {}
        findings: list[Finding] = []
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []):
                findings.append(self._vulnerability_finding(result, vuln, host, resources))
            for misconfig in result.get("Misconfigurations", []):
                findings.append(self._misconfig_finding(misconfig, resources))
        return ScanRun(
            scanner=self.scanner_name,
            started_at=_parse_timestamp(data["CreatedAt"]),
            findings=findings,
            resources=resources,
        )

    def _resolve_host(self, data: dict) -> tuple[ResourceRef, Resolution] | None:
        if data.get("ArtifactType") != "filesystem":
            return None
        hostname = PurePosixPath(data.get("ArtifactName", "")).name
        ref = ResourceRef(scheme=RefScheme.NAME, value=hostname, scanner=self.scanner_name)
        resolution = resolve(ref)
        if resolution is None:
            return None
        return ref, resolution

    def _vulnerability_finding(
        self,
        result: dict,
        vuln: dict,
        host: tuple[ResourceRef, Resolution] | None,
        resources: dict[str, Resource],
    ) -> Finding:
        if host is not None:
            ref, resolution = host
        else:
            instance_id = result["Target"].split(" ", 1)[0]
            ref = ResourceRef(
                scheme=RefScheme.CLOUD_ID, value=instance_id, scanner=self.scanner_name
            )
            resolution = resolve(ref)
        if resolution is not None:
            self._record_resource(resources, ref, resolution)
        return Finding(
            scanner=self.scanner_name,
            rule_id=vuln["VulnerabilityID"],
            category=Category.VULNERABILITY,
            severity=Severity.from_severity_string(vuln.get("Severity")),
            title=vuln.get("Title") or vuln["VulnerabilityID"],
            resource_ids=[str(resolution.key)] if resolution else [],
            resolutions=[resolution] if resolution else [],
            cve=vuln["VulnerabilityID"],
            raw=vuln,
        )

    def _misconfig_finding(self, misconfig: dict, resources: dict[str, Resource]) -> Finding:
        rule_id = misconfig.get("AVDID") or misconfig["ID"]
        cause = misconfig.get("CauseMetadata", {})
        resolution = None
        if resource := cause.get("Resource"):
            ref = ResourceRef(scheme=RefScheme.TERRAFORM, value=resource, scanner=self.scanner_name)
            resolution = resolve(ref)
            if resolution is not None:
                self._record_resource(resources, ref, resolution)
        return Finding(
            scanner=self.scanner_name,
            rule_id=rule_id,
            category=_MISCONFIG_CATEGORY.get(rule_id.removeprefix("AVD-"), Category.UNCATEGORIZED),
            severity=Severity.from_severity_string(misconfig.get("Severity")),
            title=misconfig.get("Title") or rule_id,
            resource_ids=[str(resolution.key)] if resolution else [],
            resolutions=[resolution] if resolution else [],
            cve=None,
            raw=misconfig,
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
