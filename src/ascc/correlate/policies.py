"""What the run's own policy documents say about access to a data store
(CLAUDE.md, "Graph and chains (A2)", Identity policies).

ASCC is not a policy evaluator. It recognises the two ends, full access and
full denial, and names what lies in between, so that the graph neither draws a
path a Deny closes nor passes an unread policy off as "no access". Facts are
kept per ARN: a MatchKey carries no account and does not tell "_" from "-", so
one graph node can hold several roles.

Pure and deterministic: stdlib only, no clock, no I/O, sorted everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING

from ascc.schema.identity import ARN_RE, MatchKey, RefScheme, ResourceRef, resolve

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from ascc.correlate.run import CorrelationRun

# A wildcard policy reaches only nodes where data lives, and only a principal
# holds one (CLAUDE.md, "Graph and chains (A2)"; runbook O49). A node counts
# when any member is of one of these (service, resource_type) pairs.
DATA_STORE_TYPES: frozenset[tuple[str, str]] = frozenset({("s3", "bucket")})
PRINCIPAL_TYPES: frozenset[tuple[str, str]] = frozenset({("iam", "role"), ("iam", "user")})
_STORE_SERVICES: tuple[str, ...] = tuple(sorted({service for service, _ in DATA_STORE_TYPES}))
# can_access says that the principal can read the data: a Deny counts only when
# it can stop this action.
READ_ACTION: dict[str, str] = {"s3": "s3:getobject"}
_TLS_VERSIONS = frozenset({"1.0", "1.1", "1.2", "1.3"})

FULL, DENIED, UNEVALUATED, NO_ACCESS = "full", "denied", "unevaluated", "none"
_ALLOW_ALL = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@dataclass(slots=True)
class Principal:
    """One role or user, by ARN."""

    uid: str
    node: MatchKey
    account: str
    name: str
    scanner: str
    # Inline policy name -> its documents; none when only the name is known.
    inline: dict[str, list[dict]] = field(default_factory=dict)
    attached: set[str] = field(default_factory=set)
    listed: bool = False  # the record that names all its policies was read
    boundary: str | None = None  # ARN of its permissions boundary; "" when not given
    assumed: bool = False  # an instance profile of its account carries its name


@dataclass(frozen=True, slots=True)
class Access:
    """What a principal's own policies say about one service."""

    kind: str
    evidence: str = ""
    limits: frozenset[str] = frozenset()
    unread: bool = False  # a policy is known by name only
    boundary_read: bool = False  # the boundary's document was read and stops nothing


@dataclass(slots=True)
class PolicyFacts:
    principals: dict[str, Principal] = field(default_factory=dict)
    on_node: dict[MatchKey, list[Principal]] = field(default_factory=dict)
    managed: dict[str, list[dict]] = field(default_factory=dict)  # policy ARN -> documents
    stores: dict[MatchKey, list[dict]] = field(default_factory=dict)  # node -> bucket policies
    access: dict[str, dict[str, Access]] = field(default_factory=dict)  # ARN -> service -> access
    profiles: set[tuple[str, str]] = field(default_factory=set)  # (account, name)


def resolve_arn(value: str, scanner: str) -> MatchKey | None:
    resolution = resolve(ResourceRef(scheme=RefScheme.ARN, value=value, scanner=scanner))
    return resolution.key if resolution else None


def metadata_of(data: dict) -> dict:
    metadata = data.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def profile_arn_of(data: dict) -> str | None:
    arn = data.get("iam_instance_profile_arn")
    profile = metadata_of(data).get("instance_profile")
    if arn is None and isinstance(profile, dict):
        arn = profile.get("Arn")
    return arn if isinstance(arn, str) else None


def profile_role(profile_arn: str) -> tuple[str, str] | None:
    """(account, name) of the role an instance profile stands for, by its name."""
    m = ARN_RE.match(profile_arn)
    if not m or not m["tail"].startswith("instance-profile/"):
        return None
    return m["account"], m["tail"].split("/")[-1]


def inline_documents(data: dict) -> list[dict]:
    """Inline policy documents a resource carries. Current OCSF: an inline
    policy is its own resource whose uid is the ARN of the role that holds it."""
    documents: list[dict] = []
    if data.get("inline_policy_actions") == ["*"] and data.get("inline_policy_resources") == ["*"]:
        documents.append(_ALLOW_ALL)
    metadata = metadata_of(data)
    if metadata.get("type") == "Inline" and isinstance(metadata.get("document"), dict):
        documents.append(metadata["document"])
    return documents


def read_policies(run: CorrelationRun, node_of: Mapping[MatchKey, MatchKey]) -> PolicyFacts:
    facts = PolicyFacts()
    for scan in run.scan_runs:
        for finding in scan.findings:
            raw = finding.raw if isinstance(finding.raw, dict) else {}
            for res in raw.get("resources") or ():
                if isinstance(res, dict) and isinstance(res.get("uid"), str):
                    data = res.get("data") if isinstance(res.get("data"), dict) else {}
                    _read_resource(facts, res["uid"], data, scan.scanner, node_of)
    for uid, principal in sorted(facts.principals.items()):
        principal.assumed = (principal.account, principal.name.lower()) in facts.profiles
        facts.on_node.setdefault(principal.node, []).append(principal)
        facts.access[uid] = {s: _access(principal, s, facts.managed) for s in _STORE_SERVICES}
    return facts


def _read_resource(
    facts: PolicyFacts,
    uid: str,
    data: dict,
    scanner: str,
    node_of: Mapping[MatchKey, MatchKey],
) -> None:
    metadata = metadata_of(data)
    profile_arn = profile_arn_of(data)
    profile = profile_role(profile_arn) if profile_arn is not None else None
    if profile is not None:
        facts.profiles.add((profile[0], profile[1].lower()))

    key = resolve_arn(uid, scanner)
    node = node_of.get(key) if key else None
    if key is None or node is None:
        return
    kind = (key.service, key.resource_type)
    if kind in DATA_STORE_TYPES and isinstance(metadata.get("policy"), dict):
        # Prowler: {} is "no policy", null is a call that failed.
        facts.stores.setdefault(node, []).append(metadata["policy"])
    if kind == ("iam", "policy") and isinstance(metadata.get("document"), dict):
        facts.managed.setdefault(uid, []).append(metadata["document"])
    if kind in PRINCIPAL_TYPES:
        account, name = uid.split(":")[4], uid.split("/")[-1]
        principal = facts.principals.setdefault(uid, Principal(uid, node, account, name, scanner))
        _read_principal(principal, data, metadata)


def _read_principal(principal: Principal, data: dict, metadata: dict) -> None:
    documents = inline_documents(data)
    if documents or metadata.get("type") == "Inline":
        principal.inline.setdefault(str(metadata.get("name") or ""), []).extend(documents)
    names, attached = metadata.get("inline_policies"), metadata.get("attached_policies")
    if isinstance(names, list) and isinstance(attached, list):
        principal.listed = True
        for name in names:
            principal.inline.setdefault(str(name), [])
        principal.attached.update(str(p.get("PolicyArn")) for p in attached if isinstance(p, dict))
    boundary = metadata.get("permissions_boundary")
    if isinstance(boundary, dict):
        principal.boundary = str(boundary.get("PermissionsBoundaryArn") or "")


def statements_of(document: dict) -> list[dict]:
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements or () if isinstance(s, dict)]


def _strings(value: object) -> tuple[str, ...]:
    values = value if isinstance(value, list) else [value]
    return tuple(v for v in values if isinstance(v, str))


def _is_full(statement: dict, service: str) -> bool:
    """Every action of the service on every resource, Condition aside."""
    actions = {action.lower() for action in _strings(statement.get("Action"))}
    every_action = bool(actions & {"*", "*:*", f"{service}:*"})
    return every_action and "*" in _strings(statement.get("Resource"))


def _touches(statement: dict, service: str) -> bool:
    """False only when every action names another service."""
    actions = _strings(statement.get("Action"))
    if not actions or "NotAction" in statement:
        return True
    return any(fnmatchcase(service, action.lower().split(":")[0]) for action in actions)


def _reads(statement: dict, service: str) -> bool:
    """The statement covers reading data, its Resource and Condition aside."""
    read = READ_ACTION[service]
    if "NotAction" in statement:
        excluded = _strings(statement["NotAction"])
        return not any(fnmatchcase(read, action.lower()) for action in excluded)
    return any(fnmatchcase(read, action.lower()) for action in _strings(statement.get("Action")))


def _needs_weak_transport(statement: dict) -> bool:
    """The statement applies only to plain HTTP or an old TLS version. Tests in
    one Condition are joined by AND, so one such test is enough."""
    condition = statement.get("Condition")
    for operator, tests in condition.items() if isinstance(condition, dict) else ():
        name = operator.lower().removesuffix("ifexists")
        for key, value in tests.items() if isinstance(tests, dict) else ():
            values = {str(v).lower() for v in (value if isinstance(value, list) else [value])}
            if (name, key.lower()) == ("bool", "aws:securetransport") and values == {"false"}:
                return True
            if (name, key.lower()) == ("numericlessthan", "s3:tlsversion") and (
                values <= _TLS_VERSIONS
            ):
                return True
    return False


def stops_read(statement: dict, service: str) -> bool:
    """A Deny that can stop a read over HTTPS."""
    return (
        statement.get("Effect") == "Deny"
        and _reads(statement, service)
        and not _needs_weak_transport(statement)
    )


def _always(statement: dict) -> bool:
    return "*" in _strings(statement.get("Resource")) and not statement.get("Condition")


def allows_all(document: dict) -> bool:
    """An Allow statement with Action "*" and Resource "*"."""
    return any(s.get("Effect") == "Allow" and _is_full(s, "*") for s in statements_of(document))


def _documents(
    principal: Principal, managed: Mapping[str, list[dict]]
) -> Iterator[tuple[str, list[dict]]]:
    """(how the principal holds the policy, its documents). No document means
    that the run carries only the policy's name."""
    for _, documents in sorted(principal.inline.items()):
        yield "inline_policy", documents
    for arn in sorted(principal.attached):
        yield f"attached_policy={arn}", _managed_documents(arn, managed)


def _managed_documents(arn: str, managed: Mapping[str, list[dict]]) -> list[dict]:
    admin = arn.endswith(":iam::aws:policy/AdministratorAccess")
    return [_ALLOW_ALL] if admin else managed.get(arn, [])


def _boundary(documents: list[dict], service: str) -> str:
    """What a permissions boundary leaves of a read: a boundary grants nothing,
    so a read it does not allow is denied."""
    if not documents:
        return UNEVALUATED
    statements = [s for document in documents for s in statements_of(document)]
    denies = [s for s in statements if stops_read(s, service)]
    allows = [s for s in statements if s.get("Effect") == "Allow" and _reads(s, service)]
    if not allows or any(_always(s) for s in denies):
        return DENIED
    return UNEVALUATED if denies or not any(_always(s) for s in allows) else FULL


def _access(principal: Principal, service: str, managed: Mapping[str, list[dict]]) -> Access:
    allows: list[tuple[bool, str]] = []
    limits: set[str] = set()
    unread = False
    partial = not principal.listed
    boundary = FULL
    if principal.boundary is not None:
        boundary = _boundary(_managed_documents(principal.boundary, managed), service)
        if boundary == DENIED:
            return Access(DENIED)
    for label, documents in _documents(principal, managed):
        unread = unread or not documents
        for statement in (s for document in documents for s in statements_of(document)):
            if statement.get("Effect") == "Deny":
                if stops_read(statement, service):
                    if _always(statement):
                        return Access(DENIED)
                    limits.add("deny_statement")
                continue
            if not _touches(statement, service):
                continue
            full, conditional = _is_full(statement, service), bool(statement.get("Condition"))
            if full and statement.get("Effect") == "Allow":
                everything = {"*", "*:*"} & set(_strings(statement.get("Action")))
                actions = "*" if everything else f"{service}:*"
                evidence = f"{principal.uid} {label} actions={actions} resources=*"
                allows.append((conditional, evidence))
            else:
                partial = True
    if not allows:
        return Access(UNEVALUATED if partial or unread else NO_ACCESS)
    if boundary != FULL:
        limits.add("permissions_boundary")
    conditional, evidence = min(allows)  # an unconditional Allow comes first
    if conditional:
        limits.add("condition")
    boundary_read = principal.boundary is not None and boundary == FULL
    return Access(FULL, evidence, frozenset(limits), unread, boundary_read)


def holders(facts: PolicyFacts) -> tuple[list[Principal], frozenset[MatchKey]]:
    """The principals whose access is drawn, and the nodes where none is.

    A path runs instance -> node -> data, so the role an instance assumes must
    be the role that has access. Where instances assume several roles of one
    node, or one that has no access while another has, the node is ambiguous.
    No path runs through a node no instance assumes: all its holders count.
    """
    drawn: list[Principal] = []
    ambiguous: set[MatchKey] = set()
    for node, principals in facts.on_node.items():
        holding = [
            p for p in principals if any(a.kind == FULL for a in facts.access[p.uid].values())
        ]
        assumed = [p for p in principals if p.assumed]
        if not assumed:
            drawn.extend(holding)
        elif len(assumed) == 1 and assumed[0] in holding:
            drawn.append(assumed[0])
        elif holding:
            ambiguous.add(node)
    return drawn, frozenset(ambiguous)


def is_unevaluated(node: MatchKey, facts: PolicyFacts) -> bool:
    """An instance assumes a role of this node and the run does not say what
    the role may do: the "no edge" that follows is not "no access"."""
    assumed = [p for p in facts.on_node.get(node, ()) if p.assumed]
    kinds = {access.kind for p in assumed for access in facts.access[p.uid].values()}
    return not kinds or UNEVALUATED in kinds
