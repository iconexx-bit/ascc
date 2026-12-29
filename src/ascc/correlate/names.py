"""Links by Name tag (CLAUDE.md, "Name tag links").

Prowler knows a resource by its ID, Trivy and Checkov by its Terraform name;
the Name tag of the live resource is what the two have in common. A tag is
free text and not unique, so this module decides which of those links are
drawn: only a name that another scanner used, and only when one live resource
carries it. A name with several owners is reported, never guessed.

Pure and deterministic: stdlib only, no clock, no I/O.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from ascc.schema.identity import MatchKey
    from ascc.schema.models import BridgeFact, Resource, ScanRun

NAME_TAG = "name_tag"
# Resolutions in which a scanner knew the resource by a name, not by its ID.
_NAME_METHODS = frozenset(
    {"terraform_natural_name", "terraform_generated_id_unbridged", "filesystem_path_heuristic"}
)


@dataclass(frozen=True, slots=True)
class NameLinks:
    facts: tuple[BridgeFact, ...]
    # Keys that are in a cluster through a Name tag only.
    named: frozenset[MatchKey]
    # Names that another scanner used and several resources carry, sorted.
    ambiguous: tuple[MatchKey, ...]


def link_names(
    runs: Sequence[ScanRun], history: Iterable[BridgeFact], resources: Mapping[str, Resource]
) -> NameLinks:
    history = tuple(history)
    used = {
        resource.key
        for resource in resources.values()
        if any(r.method in _NAME_METHODS for r in resource.resolutions)
    }
    # Other bridges count as owners too: a tag must not connect two clusters.
    owners: dict[MatchKey, set[MatchKey]] = defaultdict(set)
    bridged: set[tuple[MatchKey, MatchKey]] = set()
    for fact in (*(f for run in runs for f in run.bridge_facts), *history):
        if fact.method != NAME_TAG:
            owners[fact.left].add(fact.right)
            owners[fact.right].add(fact.left)
            bridged.add((fact.left, fact.right))

    live: set[MatchKey] = set()
    claimed: set[MatchKey] = set()
    for run in runs:
        for owner, name in run.live_names.items():
            live.add(owner)
            if name is not None:
                owners[name].add(owner)
                claimed.add(name)

    # Pair -> (fact, its sides that are names another scanner used).
    links: dict[tuple[MatchKey, MatchKey], tuple[BridgeFact, tuple[MatchKey, ...]]] = {}
    for run in runs:
        for fact in run.bridge_facts:
            if fact.method != NAME_TAG:
                continue
            name = fact.right if run.live_names.get(fact.left) == fact.right else fact.left
            if name in used:
                links.setdefault((fact.left, fact.right), (fact, (name,)))
    # History fills gaps and never argues with this run: a resource or a name
    # that this run saw speaks for itself. The store does not say which side is
    # the name, so each side that a scanner used as one has to be clear.
    for fact in history:
        pair = (fact.left, fact.right)
        if fact.method != NAME_TAG or live.intersection(pair) or claimed.intersection(pair):
            continue
        names = tuple(key for key in pair if key in used)
        for name, owner in (pair, pair[::-1]):
            if name in used:
                owners[name].add(owner)
        if names:
            links.setdefault(pair, (fact, names))

    def unclear(name: MatchKey) -> bool:
        return name in live or len(owners[name]) > 1

    ambiguous = {name for name in used & claimed if unclear(name)}
    ambiguous.update(name for _, names in links.values() for name in names if unclear(name))
    drawn = [
        (fact, names)
        for pair, (fact, names) in links.items()
        if pair not in bridged and not ambiguous.intersection(names)
    ]
    return NameLinks(
        facts=tuple(fact for fact, _ in drawn),
        named=frozenset(name for _, names in drawn for name in names),
        ambiguous=tuple(sorted(ambiguous, key=str)),
    )
