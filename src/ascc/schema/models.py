"""Нормализованная модель: Resource, Finding, ScanRun. Resource-centric — findings навешиваются на ресурс."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .identity import MatchKey, Resolution, ResourceRef
from .taxonomy import Category, Severity


@dataclass(slots=True)
class Resource:
    """Канонический ресурс. Первичная сущность (resource-centric schema)."""

    key: MatchKey
    refs: list[ResourceRef] = field(default_factory=list)
    resolutions: list[Resolution] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def resource_id(self) -> str:
        return str(self.key)

    @property
    def seen_by(self) -> set[str]:
        return {r.scanner for r in self.refs}


@dataclass(frozen=True, slots=True)
class BridgeFact:
    """Свидетельство одного сканера, что два ключа обозначают один ресурс.

    Пара (left, right) не упорядочена по смыслу — нормализуется здесь,
    в __post_init__, а не через кастомный __eq__/__hash__.
    """

    left: MatchKey
    right: MatchKey
    method: str
    confidence: float
    source: str
    evidence: str

    def __post_init__(self) -> None:
        a, b = self.left, self.right
        if str(b) < str(a):
            a, b = b, a
        object.__setattr__(self, "left", a)
        object.__setattr__(self, "right", b)


@dataclass(slots=True)
class Finding:
    """Сырая находка одного сканера, привязанная к одному или нескольким ресурсам."""

    scanner: str
    rule_id: str
    category: Category
    severity: Severity
    title: str
    resource_ids: list[str] = field(default_factory=list)
    resolutions: list[Resolution] = field(default_factory=list)
    cve: str | None = None
    raw: dict = field(default_factory=dict)

    @property
    def min_confidence(self) -> float:
        """Слабейшее звено привязки. correlate/ должен учитывать это при слиянии."""
        return min((r.confidence for r in self.resolutions), default=0.0)

    @property
    def dedup_key(self) -> tuple[str, ...]:
        # (resource_id, rule_id, scanner) — по README, НЕ по тексту описания
        return tuple(sorted(self.resource_ids)) + (self.rule_id, self.scanner)


@dataclass(frozen=True, slots=True)
class Evidence:
    """A control verified (or explicitly not verified) on a resource: the
    PASS side of a judgement, which is not a finding (CLAUDE.md, "Runtime
    evidence (A3)"). status is "verified" or "not_verified"; resolution says
    how the resource was named and how far that naming is trusted."""

    resource_id: str
    scanner: str
    rule_id: str
    control: str
    status: str
    message: str
    resolution: Resolution
    provenance: tuple[tuple[str, str], ...] = ()


@dataclass(slots=True)
class ScanRun:
    scanner: str
    started_at: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    resources: dict[str, Resource] = field(default_factory=dict)
    bridge_facts: list[BridgeFact] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    # Every live resource the scan names, a passed check included, with the key
    # its Name tag stands for, or None (CLAUDE.md, "Name tag links").
    live_names: dict[MatchKey, MatchKey | None] = field(default_factory=dict)
