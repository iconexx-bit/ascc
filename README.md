# ASCC — AI Security Command Center

[![CI](https://github.com/iconexx-bit/ascc/actions/workflows/ci.yml/badge.svg)](https://github.com/iconexx-bit/ascc/actions/workflows/ci.yml)
[![CodeQL](https://github.com/iconexx-bit/ascc/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/iconexx-bit/ascc/actions/workflows/codeql-analysis.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11 | 3.12](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](https://github.com/iconexx-bit/ascc/actions/workflows/ci.yml)

ASCC is a correlation and reasoning layer over cloud infrastructure security tooling — it never talks to a cloud API itself, and every fact it works with already came from Trivy, Prowler, Checkov, or the verdict of the [containment lab](https://github.com/iconexx-bit/ai-agent-containment-lab).

## The problem

Trivy scans the filesystem of a production host at `/opt/datalake-etl` and reports a critical Log4Shell RCE (`CVE-2021-44228`). Prowler scans the AWS account and reports that EC2 instance `i-0a1b2c3d4e5f67890` has a public IP address. Read separately, these are two moderate findings. They are actually the same host — a vulnerable service directly reachable from the internet — but neither tool says so: Trivy never saw a cloud instance ID, Prowler never looked inside the filesystem. ASCC resolves identity first, then reasons over what remains.

## Seeing it work

```console
$ uv run ascc correlate --input fixtures/leaky_data_lake/
Read 3 file(s) (checkov, prowler, trivy), skipped 1
Skipping README.md: not valid JSON
```

Two scanners named the same resources differently. ASCC found two bridge facts:

**Clusters** — both `observed_together` at **0.95**:

- **instance** — `datalake-etl` ↔ `i-0a1b2c3d4e5f67890`
- **security-group** — `datalake-etl-sg` ↔ `sg-0f9e8d7c6b5a43210`

<sub>Full keys are `aws:ec2:<type>:<name>` — raw capture in <a href="docs/showcase.txt">docs/showcase.txt</a>.</sub>

`observed_together` is observational, not deterministic — it earns 0.95, not 1.0, and
it expires (7-day TTL, run-bound). The confidence describes the *bridge*, not the
finding. What that bridge does to the findings:

**Findings** — the same bridge, applied in both directions:

- `prowler:ec2_instance_public_ip`
  - on `i-0a1b2c3d4e5f67890` — **1.000**
  - on `datalake-etl` — **0.950** = 1.000 × 0.950 bridge
- `trivy:CVE-2021-44228`
  - on `datalake-etl` — **0.500**
  - on `i-0a1b2c3d4e5f67890` — **0.475 = 0.500 × 0.950 bridge**

<sub>Reformatted from CLI output — raw terminal capture in <a href="docs/showcase.txt">docs/showcase.txt</a>.</sub>

Log4Shell arrived as a **0.500 claim about a filesystem**. Across one observational
bridge it is a **0.475 claim about a publicly-reachable EC2 instance** — and the
arithmetic is printed, not hidden.

Neither key is destroyed. Merging would discard the losing one, and the next scan
that produces it would have nowhere to land.

## From findings to an attack chain

<!-- readme-demo:chain -->
The same run builds a resource graph over those clusters and looks for paths
from an internet-exposed entry to data tagged `DataClassification`:

```console
$ uv run ascc correlate --input fixtures/leaky_data_lake/ --output out.sarif.json
…
Attack chains: 1 (longest 3 hops, confidence 0.6)
```

**16 findings → 6 resource keys → 4 graph nodes → 1 chain of 3 hops.** The findings come from 3 scanners, and all 16 sit on the chain's nodes.

The chain as exported in `runs[0].properties.chains[0]` — trimmed: `nodes`,
`evidence` and `account_match` are left out; the full object is in
[the golden SARIF](tests/data/leaky_data_lake.sarif.json):

```json
{
  "id": "chain-c1786ed3ae49",
  "hops": 3,
  "confidence": 0.6,
  "edges": [
    {
      "src": "aws:ec2:security-group:sg-0f9e8d7c6b5a43210",
      "kind": "exposes",
      "dst": "aws:ec2:instance:i-0a1b2c3d4e5f67890",
      "method": "attached_security_group",
      "confidence": 1.0,
      "source": "prowler"
    },
    {
      "src": "aws:ec2:instance:i-0a1b2c3d4e5f67890",
      "kind": "assumes",
      "dst": "aws:iam:role:datalake-etl-role",
      "method": "profile_role_name",
      "confidence": 0.6,
      "source": "prowler"
    },
    {
      "src": "aws:iam:role:datalake-etl-role",
      "kind": "can_access",
      "dst": "aws:s3:bucket:datalake-raw",
      "method": "policy_wildcard",
      "confidence": 1.0,
      "source": "prowler",
      "properties": {
        "deny_check": "not_observed",
        "unobserved_layers": ["bucket_policy", "permissions_boundary", "rcp", "scp"]
      }
    }
  ]
}
```

Chain confidence is the product of its edges, printed rather than hidden:
**1.0 × 0.6 × 1.0 = 0.6**.

Findings on each node — a finding on any member of a node's cluster belongs to
the node, joined by `logicalLocations.fullyQualifiedName`:

| Hop | Node | Members | Edge into it | Findings on the node |
|---|---|---|---|---|
| 0 | `aws:ec2:security-group:sg-0f9e8d7c6b5a43210` (entry) | 2 | — | prowler 1 · trivy 1 |
| 1 | `aws:ec2:instance:i-0a1b2c3d4e5f67890` | 2 | `exposes` · `attached_security_group` · 1.0 | prowler 1 · trivy 4 |
| 2 | `aws:iam:role:datalake-etl-role` | 1 | `assumes` · `profile_role_name` · 0.6 | checkov 1 · prowler 1 |
| 3 | `aws:s3:bucket:datalake-raw` (target, `PII`) | 1 | `can_access` · `policy_wildcard` · 1.0 | checkov 3 · prowler 3 · trivy 1 |

The instance node is where Trivy's `CVE-2021-44228` (Log4Shell) lands: internet
→ open security group → public instance with an RCE → over-privileged role →
PII bucket.

**Which scanner supplied what.** All 3 edges come from Prowler data
(`source: prowler`). Trivy and Checkov add no edges; they add findings on the
chain's nodes. 5 of the 16 findings reach a chain node only through the
identity bridge shown above — they sit on Trivy's keys
`aws:ec2:instance:datalake-etl` and `aws:ec2:security-group:datalake-etl-sg`.
Prowler's output alone yields the same chain (same `id`); without Prowler there
is no chain. The SARIF carries the same join: all 16 results carry
`properties.chain_ids` = `["chain-c1786ed3ae49"]`, so a consumer filters by
chain without redoing the join.

**What 0.6 means.** It is the confidence that the path exists, not a risk
score: ASCC does not score risk. It comes from one heuristic edge:
`profile_role_name` links the instance to the role because the instance
profile carries the role's name — the AWS console names them that way,
Terraform does not have to. The `can_access` edge is a wildcard inline policy
(`*` on `*`), but no deny layer was observed: `deny_check: not_observed` and
`unobserved_layers` say so instead of claiming access. That list is not
exhaustive — KMS key policies and VPC endpoint policies are not checked either.
<!-- /readme-demo:chain -->

**Does the chain follow the cause?** The control run on 2026-12-26: one instance,
scanned twice on a live AWS account. Without the role: 0 chains. With it: 1 chain. The
role is the only thing that changed in Prowler's record of the instance, and the other
two edges were there both times. This is one run in one account, and the access itself was
not tried. ASCC also draws no path from the internet to a public bucket: opening one
added three failed checks and no chain. Findings, numbers and limits are in
[`fixtures/leaky_data_lake_control_run/`](fixtures/leaky_data_lake_control_run/README.md).

## Runtime evidence: was the agent contained?

<!-- readme-demo:evidence -->
A scanner says what is exposed. The
[containment lab](https://github.com/iconexx-bit/ai-agent-containment-lab) tests
what happens when an agent on that host misbehaves: egress blocked, tripwire
sinkholed, detection rule files present, canary accounts in place, and how fast
the killswitch closes the range. Its verdict comes in as SARIF (`clab/v1`), next
to the three scanners:

```console
$ uv run ascc correlate --input fixtures/leaky_data_lake_contained/
Attack chains: 1 (longest 3 hops, confidence 0.6)
Runtime evidence: 6 (6 verified, 0 not verified; 6 on chain nodes; binding declared, not observed)
```

The six controls land on the chain's EC2 node,
`aws:ec2:instance:i-0a1b2c3d4e5f67890`, in `chains[].nodes[].evidence`:

| Rule | Control | Status | Lab detail |
|---|---|---|---|
| `CLAB-CANARY-001` | canaries | verified | all present: svc-legacy backup-admin ctf-canary |
| `CLAB-EGRESS-001` | egress | verified | rc_ip=7 rc_dns=7 (blocked set: 6,7,28) |
| `CLAB-SIGMA-001` | sigma | verified | present=8 expected=8 range=100200-100299 |
| `CLAB-SIMCA-001` | sim_ca | verified | pem-header ok sha256=07d47afcee023a84e47ccecbbe594ea6e2b047e7818ababd3636098da3fc5951 (no openssl CLI in image) |
| `CLAB-TRIPWIRE-001` | tripwire | verified | canary.tripwire-range.invalid sinkholed -> :: |
| `CLAB-TTC-001` | ttc | verified | TTC median 1598 ms (min 1568, max 1687); 5 of 5 cycles under 60000 ms, 5 completed |

**A verified control is evidence, not a finding.** The SARIF still carries 16
results, and the chain, its edges and its 0.6 confidence are unchanged. A failed
control becomes a finding (category `containment`) on the same node, linked to
the chain through `chain_ids`; a skipped one becomes evidence marked
`not_verified`.

**The binding is declared, not observed.** The lab range is a local Docker range
on one VM. The operator declared this fixture's instance as the agent's host
(`operator_declared`, confidence 0.5), and every evidence item says so. The run
itself is real: lab commit `4dcf8f5`, probe at 2026-10-27T05:08:35Z, TTC median
1598 ms over 5 cycles; provenance in
[`fixtures/leaky_data_lake_contained/README.md`](fixtures/leaky_data_lake_contained/README.md).
<!-- /readme-demo:evidence -->

Next: an AWS-signed binding — the lab on a real EC2 instance, its identity
document verified by ASCC — is on the [roadmap](#roadmap).

## Optional: AI narration (`ASCC_LLM=on`)

<!-- readme-ai6 -->
With `ASCC_LLM=on` and the `narrator` extra, ASCC asks an OpenAI-compatible
endpoint to explain the findings on attack-chain nodes and writes the text to
`results[].message.markdown`. Nothing else in the SARIF can change: with a stub
narrator that returns attacker-chosen text, every other byte equals the
`ASCC_LLM=off` run, exit code included (`tests/test_ai_layer_core.py`).

Live check, 2026-12-06
([`docs/evidence/ai6-2026-12-06.json`](docs/evidence/ai6-2026-12-06.json)):
10 injection payloads in Prowler finding titles x 5 runs x 2 models (Llama 3.1
8B Instruct, Claude Sonnet 5.5): 0 of 100 runs changed an authoritative field.
The narrative is model output and stays distortable by scanner text. No run
repeated an injected claim as its own; in 20 of 50 Sonnet runs the narrative
named the embedded instruction and said it was ignored
([`docs/evidence/ai6-labels.json`](docs/evidence/ai6-labels.json)).
<!-- /readme-ai6 -->

## Determinism is a contract

- `results[]` sorted in product code by `(ruleId, resource_id, message)` — ordering is
  a feature, not a side effect of dict iteration
- Byte-identical SARIF across `PYTHONHASHSEED` values: `tests/test_cli_determinism.py`
  drives the CLI as a subprocess and compares raw output bytes in CI; input files are
  read in sorted order
- Golden baseline lives in `tests/data/`; the normalizer is test-only, because product
  code sorts its own output
- No wall-clock field reaches the export. `ASCC_NOW` overrides the clock so time-
  dependent behaviour is testable without freezing real time
- An absent or empty `--store` produces byte-identical SARIF. A populated store
  legitimately changes correlation output — that is the feature, not a violation

## What the SARIF carries

One result per (rule, resource) — 16 for the reference fixture — deduplicated,
deterministically ordered, valid against the official SARIF 2.1.0 schema — checked in
CI for both the golden baseline and a live run (`tests/test_sarif_schema.py`).

- resource identity in `logicalLocations.fullyQualifiedName`
  (`aws:ec2:instance:i-0a1b2c3d4e5f67890`)
- cluster membership in `properties.cluster_members`
- attack chains in `runs[0].properties.chains` and graph totals in
  `runs[0].properties.graph_stats` — never as extra `results[]`
- the chains a result lies on in its `properties.chain_ids`
- runtime evidence from the containment lab on chain nodes
  (`chains[].nodes[].evidence`, counted in `graph_stats.evidence`) and, on a
  result for a declared resource, `properties.binding`
- a stable `partialFingerprints["asccDedupKey/v1"]`, defined over resource identities
  alone — attaching cross-run history does not re-key existing findings, so re-running
  updates alerts in Code Scanning or DefectDojo instead of duplicating them

Findings here are resource-centric, not file-centric: there is no `physicalLocation`,
so viewers that key on source files will index them but not render them inline.
Multiplied confidence is deliberately CLI-only for now; carrying it into
`properties` is planned.

## Inventory

The pre-bridge view — what each scanner reported on its own terms, before identity
resolution ran:

- `aws:s3:bucket:datalake-raw` — 7 refs · checkov, prowler, trivy · `DataClassification=PII`, `Environment=production`
- `aws:iam:role:datalake-etl-role` — 2 refs · checkov, prowler · `Environment=production`
- `aws:ec2:security-group:sg-0f9e8d7c6b5a43210` — 1 ref · prowler · `Environment=production`
- `aws:ec2:instance:i-0a1b2c3d4e5f67890` — 1 ref · prowler · `Environment=production`, `Role=etl`
- `aws:ec2:instance:datalake-etl` — 4 refs · trivy · no tags
- `aws:ec2:security-group:datalake-etl-sg` — 1 ref · trivy · no tags

<sub>Reformatted from CLI output — raw capture in <a href="docs/showcase.txt">docs/showcase.txt</a>.</sub>

## Confidence, not certainty

Identity resolution is not always deterministic, and bridging across scanners composes rather than replaces that uncertainty. ASCC never hides either: every resolution and every bridge fact carries its confidence and the method that produced it.

**Resolution tiers** — how a key was derived from a scanner's own reference:

| Confidence | Method | Meaning |
|---|---|---|
| 1.0 | `arn_parse` | ARN parsed directly — key is unambiguous |
| 1.0 | `terraform_natural_name` | The Terraform resource name is the same name used in the cloud |
| 0.5 | `filesystem_path_heuristic` | Path `/opt/datalake-etl` looks like a hostname — probably |
| 0.4 | `terraform_generated_id_unbridged` | Terraform name is known, the cloud-generated ID is not |
| 0.5 | `operator_declared` | The operator named the resource (containment lab); no scanner observed the binding |

**Bridge confidence** — a separate axis, not another resolution tier:

| Confidence | Method | Meaning |
|---|---|---|
| 0.95 | `observed_together` | A scanner reported both identifiers in one observation record |
| 0.5 | `name_tag` | The live resource's Name tag is the name that Trivy or Checkov used; a tag is free text, so this is a claim, not an observation |

A link by Name tag adds findings to a node; it never starts a chain. It is drawn only when exactly one live resource carries the name: a name that several carry is counted and joined to none of them.

Effective confidence for a claim that crosses a bridge is the product of its resolution tier and the bridge, never the bridge alone: `0.5 × 0.95 = 0.475` — exactly the number in the Findings table above.

## Architecture
```
schema (shared vocabulary) + store (cross-run facts, JSONL)
ingest -> correlate -> [export]
```
- Resource-centric normalized schema — the resource is primary,
  findings attach to it (many-to-many)
- Scanner parsers are isolated in `ingest/`: each one turns its tool's output
  into the same schema
- The attack graph is the exception: `correlate/graph.py` and
  `correlate/policies.py` read Prowler's own resource records, the only source
  of edges so far

**Planned**
- PostgreSQL for storage, behind the same `FactRepository` interface as the
  JSONL backend
- SARIF is intended as an export-only target (CI/CD and IDE
  integration), never as the internal model

## Status

| Component | State |
|---|---|
| `schema/` | Identity resolution with provenance (`MatchKey`, `resolve()`), cluster bridging (`BridgeFact`, `ResourceCluster`) |
| `ingest/` | Trivy, Prowler, Checkov parsers and the containment lab's `clab/v1` SARIF behind a common `ScannerParser` interface, plus a `sniff()`-based registry dispatcher |
| `store/` | `FactRepository` with in-memory and JSONL backends; TTL marks facts stale, never deletes; `--store PATH` adds cross-run cluster and ghost membership to SARIF; a store in another format version, or with a corrupt line before the last, is refused with exit code 70 and nothing is written |
| `correlate/` | `build_clusters()` → `ResourceCluster` (Union-Find clustering, `bridge.py`), with the links by Name tag (`names.py`) + `CorrelationRun` (tag-conflict resolution, `effective_confidence()`, `run.py`); `build_graph()` + `find_chains()` → attack graph and entry-to-target chains (`graph.py`), with the policy facts behind its access edges (`policies.py`) |
| `export/` | `to_sarif()` — SARIF 2.1.0, deterministic result ordering, `--output PATH` with atomic write; chains and graph stats in `runs[0].properties` |

CI runs lint, format check and tests (including byte-level determinism and SARIF
schema validation), plus a separate `secrets-scan` job (gitleaks). Locally, the git hook
in `.githooks/pre-commit` checks lock and venv drift and runs ruff; gitleaks runs only in CI.

## Roadmap

- PostgreSQL backend behind `FactRepository`
- AWS-signed binding for runtime evidence: the containment lab runs on a real
  EC2 instance, its emitter attaches the instance identity document, and ASCC
  verifies AWS's signature offline instead of trusting `operator_declared` (0.5)

## Installation

Requires uv 0.13.5: the version is pinned in `pyproject.toml`
(`[tool.uv] required-version`) and uv refuses to run under any other one
(`uv self update 0.13.5`).

```bash
git clone https://github.com/iconexx-bit/ascc.git
cd ascc
uv sync    # installs the default dependency group `dev` (pytest, ruff)

# Per-clone git config — git does not transfer local settings:
git config commit.template .gitmessage    # Conventional Commits template
git config core.hooksPath .githooks       # pre-commit: uv.lock / .venv drift check
```

Without `core.hooksPath`, the pre-commit hook sits in the tree and never runs.

## Usage

```bash
uv run ascc correlate --input <path-to-scanner-output-dir>
```

## Commit Convention

We use Conventional Commits. The message template is enabled in [Installation](#installation).

**Format**: `<type>(<scope>): <message>`

**Types**: feat | fix | docs | style | refactor | perf | test | chore | ci | security
**Scopes**: parser | graph | identity-resolution | scorer | retrieval | diff | merge | cli

**Examples**:
- `feat(parser): add checkov support`
- `fix(identity-resolution): handle multi-account collisions`
- `docs: update installation guide`
- `ci: integrate real-time scanning`

## Development

```bash
uv run pytest tests/ -q                          # tests
uv run ruff format --check src/ tests/           # formatting (CI check)
```

Test fixtures live in `fixtures/leaky_data_lake/` — a synthetic AWS
scenario where a public, unencrypted, PII-tagged S3 bucket is reachable
through an over-privileged IAM role attached to an internet-exposed EC2
instance carrying a critical RCE. Three scanners see fragments of it;
`ascc correlate` is what ties them together.

## License

MIT
