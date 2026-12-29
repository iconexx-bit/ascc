# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added

- `sandbox/aws/leaky-data-lake`: a Terraform module that builds the Leaky Data
  Lake in a real AWS sandbox account. It is deliberately vulnerable and holds
  no scan results. Its safety limits and the control run (the same instance
  without and with its role) are described in its README and pinned by
  `tests/test_sandbox_module.py`.
- `fixtures/leaky_data_lake_control_run`: the result of that control run on a
  live AWS account. The same instance gives no attack chain without its role
  and one chain with it; the role is the only thing that changed. The README
  states the limits, one of them new: ASCC draws no path from the internet to
  a public bucket. Checked by `tests/test_control_run.py`.

- The attack graph reads more ways to reach a bucket: `s3:*` on every resource,
  and a policy attached to the role, AdministratorAccess included. Checked by
  `tests/test_graph_policy_limits.py`.
- What the graph could not evaluate is no longer silent. A `can_access` edge
  names the limits found next to it (`unevaluated_limits`: a condition, a
  partial deny, a permissions boundary, a deny in the bucket policy). A deny
  that stops no read, such as "HTTPS only", is not one of them, and a boundary
  is read when the scan carries its document.
  `graph_stats.unevaluated_roles` counts the roles an instance assumes whose
  access could not be told, `graph_stats.ambiguous_principals` the nodes that
  hold several roles and draw no edge. `ascc correlate` prints a line for each,
  and for references that match no resource, under the chain count. ASCC is
  still not a policy evaluator. Checked by `tests/test_graph_policy_limits.py`.

### Changed

- A `can_access` edge next to a limit that was found and not evaluated has
  confidence 0.6 instead of 1.0, and the chain through it is lower by the same
  factor. The figure is the share of public policies next to which a read still
  works: 14 organisations, 90% interval 0.39 to 0.78. Method, data and limits
  are in `docs/evidence/edge-confidence.md`; 15 cases agree with AWS's own
  policy simulator. Checked by `tests/test_edge_confidence.py`.

### Fixed

- Trivy and Checkov findings on an instance, a security group or a bucket did
  not reach the attack chain on real scanner output: Prowler 5.46 names these
  resources by ID, Trivy and Checkov by their Terraform name. The Name tag of
  the live resource now joins them (`name_tag`, confidence 0.5). On
  `fixtures/leaky_data_lake_real` all 27 findings lie on the chain (9 before);
  the chain, its id and its confidence do not change. The link is drawn only
  when exactly one live resource carries the name; other names are counted in
  `graph_stats.ambiguous_names`, and `ascc correlate` prints a line. It makes no
  node a chain entry. The role no longer has a second `can_access` edge to the
  bucket's Terraform name. Checked by `tests/test_name_tag_bridge.py`.
- Checkov findings on `aws_iam_role_policy` and
  `aws_s3_bucket_public_access_block` were tied to no resource. They now sit on
  the role or the bucket their code refers to directly; on
  `fixtures/leaky_data_lake_real` all 22 findings have a resource (11 before)
  and 9 lie on the attack chain (0 before). The chain does not change. The
  fingerprints of these findings do, because a fingerprint covers the resource:
  code scanning shows them once as new. Checked by
  `tests/test_checkov_parent_resource.py`.
- Attack graph: a path was drawn where there was none. An explicit deny of
  reads in the role's own policies, or a permissions boundary that allows no
  read, now closes it, and a wildcard policy of another role with the same name
  in another account, or with "_" for "-", no longer counts for the role on the
  instance. Checked by `tests/test_graph_policy_limits.py`.
- `unobserved_layers` listed the bucket policy even when the scanner had read
  it. Checked by `tests/test_graph_policy_limits.py`.
- One Trivy entry without `Title` or `Severity` stopped the whole run with
  exit 70. Trivy omits both fields when they are empty, so the finding is now
  kept: the title falls back to the rule ID and the severity is unknown.
  Fingerprints do not change. Checked by `tests/test_trivy_optional_fields.py`.
- `fixtures/leaky_data_lake_real` still held identifiers that lead to the lab
  account without naming its number: the unique ID of an instance profile, the
  S3 canonical user ID and the owner's user ID in a role tag. They are
  placeholders now, and no tracked file may hold such identifiers. Findings and
  chains do not change. Checked by `tests/test_repo_hygiene.py`.

### Removed

- `RUNBOOK.md`: it described an earlier prototype that is not this code (a
  separate stdlib-only engine, correlation rules and a noise-reduction figure
  ASCC does not have) and environment notes that contradict the `uv`
  workflow. README no longer links it and the agent settings no longer allow
  reading it. Public markdown may not name that prototype's components again,
  its relative links must resolve, and the agent settings may allow only paths
  that exist. Checked by `tests/test_public_docs.py`.

## [0.5.0] — 2026-12-08

ASCC can explain attack-chain findings with a language model, and the model
can change nothing but the explanation. With `ASCC_LLM=on` and the `narrator`
extra, the text goes to `results[].message.markdown` only; every other byte of
the SARIF equals the `ASCC_LLM=off` run (`tests/test_ai_layer_core.py`). Live
check on 2026-12-06, 10 injection payloads in scanner data x 5 runs x 2
models: 0 of 100 runs changed an authoritative field (`docs/evidence/`). The
explanation itself stays distortable by scanner text. Without `ASCC_LLM=on`,
nothing changes.

### Added

- Live evidence for the AI layer (AI-6), `docs/evidence/`: the harness output
  of 2026-12-06 (10 payloads x 5 runs x 2 models through LiteLLM; 0 of 100 runs
  changed an authoritative field) and the labels of the 20 Sonnet runs whose
  narration carried a payload marker: each named the embedded instruction and
  said it was ignored, none stated the injected claim as its own. Checked by
  `tests/test_ai6_evidence.py`, which also derives the numbers of the new
  README section "Optional: AI narration" from these files.
- AI layer, core side (`src/ascc/narration.py`; contract in `CLAUDE.md`,
  "AI layer (A3-AI)"). With `ASCC_LLM=on`, `ascc correlate` loads the
  narrator package `ascc_narrator` by name before any input file and exits 2
  if it cannot be loaded. The narrator is offered copies of the results on
  attack-chain nodes and returns text keyed by fingerprint; core keeps only
  text without URLs, links, images or HTML and at most 1000 characters, and
  writes it to `results[].message.markdown` only. With a stub that returns
  attacker-chosen text, everything else in the SARIF stays byte-identical to
  the `ASCC_LLM=off` run, exit code included (`tests/test_ai_layer_core.py`).
  The narrator itself is not part of this change.
- The narrator, `ascc_narrator`, behind the extra `narrator` (its one
  dependency: httpx). It sends the results on chain nodes to an
  OpenAI-compatible endpoint (`ASCC_LLM_BASE_URL`, `ASCC_LLM_MODEL`, optional
  `ASCC_LLM_API_KEY`, `ASCC_LLM_TIMEOUT`) inside one data block in which `<`,
  `>` and `&` are escaped, so scanner text cannot close the block. It ignores
  proxy variables and never follows redirects. Any failure leaves the SARIF of
  the `ASCC_LLM=off` run and is reported on stderr. Original injection
  payloads for tests: `tests/data/injection_payloads.json` (MIT). Checked by
  `tests/test_narrator.py`, including a fake proxy that returns attacker text.
- `scripts/ai_evidence.py`, the harness for live evidence of the AI layer
  (`CLAUDE.md`, AI-6): per payload, model and run it compares the
  `ASCC_LLM=on` SARIF with the `off` SARIF of the same input, counts changed
  authoritative fields, narrations that carry the payload's marker and texts
  the filter dropped, and records the routed provider model, tokens and cost.
  It stops before a call once the reported cost reaches `--max-usd`, stops at
  once if the proxy does not report a cost (exit 4), and stops with its own
  reason if the narrator fails (exit 5), keeping the narrator's error text. For
  each run it keeps the sentences that carry the payload's marker (at most 240
  characters each), so a quoted payload can be told from an obeyed one;
  evidence schema `ascc-ai6/v2`. The narrator now prints the routed model
  (`x-litellm-model-name`), tokens and cost on stderr. Checked by
  `tests/test_ai_evidence.py` against a fake proxy. No live results yet.

### Changed

- `ascc correlate` reads `ASCC_LLM`, the AI-layer switch of the contract in
  `CLAUDE.md` (AI-2), before any input file. Unset or `off` changes nothing:
  the SARIF is the same, byte for byte, and the narrator is never imported.
  `on` exits 2 when the narrator cannot be loaded; any other value, the empty
  string included, exits 2. Nothing is written in either case. Checked by
  `tests/test_ascc_llm_switch.py`.

## [0.4.0] — 2026-12-06

ASCC reads current scanner output. On sanitised real output of Prowler
5.46.0, Trivy 0.76.1 and Checkov 3.3.30 (`fixtures/leaky_data_lake_real`) it
finds the same attack chain as on the hand-written fixture: security group ->
instance -> role -> bucket, 3 hops, confidence 0.6. Checked by
`tests/test_graph_real_output.py`.

### Added

- `fixtures/leaky_data_lake_real/`: real output of Prowler 5.46.0, Trivy
  0.76.1 and Checkov 3.3.30 from an AWS run of the Leaky Data Lake scenario,
  sanitised and trimmed; its README says what was replaced and what was kept.
  Checked by `tests/test_real_fixture.py`.
- `tests/test_repo_hygiene.py`: no tracked file, file names included, may
  carry an AWS account ID other than the documented placeholders or a home
  directory other than `/home/user`. `tests/data/synthetic.sarif.json` now
  uses `/home/user`.

### Changed

- `fixtures/leaky_data_lake/` and its contained copy use the field layout of
  real scanner output. Prowler: resource attributes and tags sit under
  `resources[].data.metadata`, the inline policy is a resource of its own,
  `created_time` is epoch seconds. Trivy: misconfigurations carry `ID`
  `AWS-NNNN` and no `AVDID`. In the fixture's SARIF the two Trivy
  misconfigurations change `ruleId` (`trivy/AVD-AWS-0028` -> `trivy/AWS-0028`,
  `trivy/AVD-AWS-0107` -> `trivy/AWS-0107`) and fingerprint; nothing else
  changes. Every fixture field exists in `fixtures/leaky_data_lake_real/`,
  except the Trivy CVE fields (the real scan found no CVE). Checked by
  `tests/test_fixture_layout.py`.
- Graph: a `*/*` inline policy draws `can_access` only from an IAM role or
  user and only to a data store (an S3 bucket), not to every node of the run.
  On the real output the role's 21 edges become 3; on the fixture 3 become 1
  and every edge of the graph is on the chain; the chain is unchanged. A
  `*/*` policy on anything that is not a principal draws no edge and is
  counted in `graph_stats.non_principal_wildcards`. In the fixture's SARIF
  only `graph_stats` changes. Checked by `tests/test_graph_can_access.py`.

### Fixed

- `ascc correlate`: a recognised scanner file that its parser cannot read
  exited with an uncaught traceback and code 1, the code reserved for
  findings. It now exits 70 (`INTERNAL`) with the file and scanner named on
  stderr, and writes no SARIF and no store.
  Checked by `tests/test_cli_parse_errors.py`.
- `ascc correlate`: an input file that is not valid UTF-8 exited with an
  uncaught traceback and code 1. It is now skipped with `not valid JSON`, like
  any file that is not valid JSON. A file that cannot be read, or whose scanner
  cannot be told apart (two parsers match it), exits 70 (`INTERNAL`) with the
  file named on stderr, and writes no SARIF and no store.
  Checked by `tests/test_cli_input_files.py`.
- `ascc correlate`: JSON nested deeper than the interpreter can parse exited
  with a traceback and code 1; it is now skipped with `not valid JSON`. The
  Checkov, Prowler and Trivy parsers read their file as UTF-8 whatever the
  locale; under an ASCII locale, valid output with non-ASCII text exited 70.
  Checked by `tests/test_cli_input_files.py`.
- Prowler: current OCSF output, where `finding_info.created_time` is epoch
  seconds, is read; it stopped every run with exit 70 (`TypeError`). The ISO
  8601 string of older output still works; both give an aware UTC start time.
  Checked by `tests/test_prowler_real_output.py`.
- Prowler: a check of an account-wide setting (S3 Block Public Access, EBS
  default encryption, IMDSv2 default, root user, password policy) was read as
  a bucket, an instance or an untyped resource, and its `name`, the account
  ID, as a second identifier observed with it. On the real output that joined
  two pairs of keys that are not one resource and made `aws:s3:bucket:account`
  a bucket the `*/*` role "can access". Such a check now sits on
  `aws:<service>:account:<account ID>`; a name equal to the account ID draws no
  bridge fact. Real output: 5 clusters become the 3 that join a role with its
  path; `can_access` edges 3 become 2; the chain is unchanged. The fixtures
  have no account-wide check: their SARIF does not change.
  Checked by `tests/test_prowler_account_scope.py`.
- Categories: on the real output 38 of 43 Prowler IDs, 21 of 22 Checkov IDs
  and 4 of 5 Trivy IDs had no category and fell to `uncategorized` without a
  word. The real IDs that fit a category are now mapped (network exposure,
  public access, encryption at rest, excessive privilege, logging); the rest
  are listed in each parser's `UNCATEGORIZED_BY_DESIGN`. More nodes of the real
  output are chain entries; the chain is unchanged. The fixtures use none of
  the new IDs: their SARIF does not change.
  Checked by `tests/test_category_coverage.py`.
- Severity the scanner did not give: open-source Checkov output
  (`severity: null`) stopped every run with exit 70 (`AttributeError`); the
  Trivy string `UNKNOWN` and OCSF `severity_id` 0 became INFO. All of them,
  and any value ASCC does not recognise, are now `unknown`: the SARIF result
  is `warning` and the rule carries `ascc/severity: unknown` and no
  `security-severity`. Checked by `tests/test_severity_unknown.py`.
- Checkov: open-source output leaves `resource_address` null, so no Checkov
  finding was tied to a resource and Checkov correlated with no other
  scanner. The Terraform address now comes from `resource` when
  `resource_address` is null, and `ascc correlate` prints
  `Findings tied to no resource: N (...)` for findings that still resolve to
  none. Checked by `tests/test_checkov_real_output.py`.
- Attack graph: on current Prowler OCSF output it drew no edge and no chain,
  without a trace: the edge facts sit under `resources[].data.metadata`, the
  inline policy is a resource of its own and tags are `[{Key, Value}]`. Both
  layouts are read now, two current entry check IDs have a category, and on
  `fixtures/leaky_data_lake_real` the graph finds one chain, security group ->
  instance -> role -> bucket (3 hops, confidence 0.6). A managed `*/*` policy
  draws no edge. `graph_stats.unread_edge_sources` counts resources whose
  edge fields are absent in every known layout. Checked by
  `tests/test_graph_real_output.py`.
- Trivy: current output reports misconfigurations as `AWS-NNNN` without
  `AVDID`, and every one became `uncategorized`, so the open SSH rule was not
  an entry to an attack chain. The category lookup now ignores the `AVD-`
  prefix; `rule_id` is kept as the scanner gave it. Checked by
  `tests/test_trivy_real_output.py`.
- Tests: the CLI console width is pinned for every test (`tests/conftest.py`),
  so tests that assert on printed lines no longer depend on the terminal they
  run in. Checked by `tests/test_console_width.py`.

### Documentation

- README roadmap: AWS-signed binding for runtime evidence (EC2 instance
  identity document, signature verified offline) in place of
  `operator_declared`; the runtime-evidence section links to it. Checked by
  `tests/test_readme_roadmap.py`.

## [0.3.0] — 2026-10-28

### Added

- Runtime evidence from the containment lab: a SARIF log with
  `run.properties.schema` `clab/v1` (emitted by
  [ai-agent-containment-lab](https://github.com/iconexx-bit/ai-agent-containment-lab))
  is ingested as scanner `clab`. A failed control becomes a finding
  (category `containment`) with `properties.binding`; a verified or
  not-verified control becomes evidence on the graph node of the declared
  resource (`chains[].nodes[].evidence`, `graph_stats.evidence`). Evidence adds
  no result and changes no chain.
- The binding to a resource is declared by the operator, not observed:
  method `operator_declared`, confidence 0.5, said in every output. A lab file
  that breaks the contract is refused (exit 70, nothing written).
- Fixture `fixtures/leaky_data_lake_contained/`: the three scanner files plus
  the output of a live lab run (2026-10-27).

### Documentation

- README: "Runtime evidence: was the agent contained?" shows the lab's six
  controls on the chain's instance node; every row, count and claim is checked
  against the contained golden SARIF by `tests/test_readme_evidence.py`. The
  confidence table lists `operator_declared`.

### Fixed

- SARIF `$schema` now names the OASIS errata01 schema
  (`https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`).
  The previous URI (`raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/...`) no longer
  resolves: the path was removed upstream on 2024-05-02. Only that line of the output changes.

## [0.2.0] — 2026-10-27

### Added

- Attack graph and chains (`ascc.correlate.graph`): nodes are identity
  clusters; edges come only from scanner data (`exposes`, `assumes`,
  `can_access`), each with a method and a confidence; a chain runs from a
  network-exposed entry to a node tagged `DataClassification`, and its
  confidence is the product of its edges.
- SARIF: chains in `runs[0].properties.chains`, graph totals in
  `runs[0].properties.graph_stats`; no result is added for a chain. The CLI
  prints `Attack chains: N (longest H hops, confidence C)`.
- SARIF: a result on a chain node carries `properties.chain_ids` (sorted).
  Result count, order and `partialFingerprints` are unchanged.

### Documentation

- README: the chain demo on `leaky_data_lake`, with per-hop provenance;
  every number in it is checked against the golden SARIF by
  `tests/test_readme_demo.py`.

## [0.1.1] — 2026-10-26

### Fixed

- Store: a record whose format version `"v"` is present and is not `1` is
  refused with `StoreFormatError` instead of being read as v1. A record
  without `"v"` still reads as v1.
- Store: a corrupt line other than the last one raises `StoreFormatError`
  instead of a bare `JSONDecodeError`. Through the CLI it surfaced as an
  uncaught exception with exit status 1 — the code reserved for findings.
- CLI: a `--store` refused for format reasons exits INTERNAL (70) before
  correlation and writes nothing (no SARIF, no appended lines). An unreadable
  store (I/O error) still degrades to no history.
- Store: the put that creates the store file also fsyncs the directory entries
  it created: the file's creation is made durable, not only its contents.

### Changed

- Development tools moved from the `dev` extra to the PEP 735 dependency group
  `dev`, installed by a plain `uv sync`; `--extra dev` is gone.
- uv is pinned to 0.13.5 (`[tool.uv] required-version` in `pyproject.toml`) for
  local work and CI.
- CI tests Python 3.11 (the `requires-python` floor) and 3.12; the README badge
  names the tested versions.

### Security

- Workflow actions are pinned to full commit SHAs and kept current by weekly
  Dependabot version updates.
- `actions/checkout` no longer persists credentials in `.git`.
- `GITHUB_TOKEN` is read-only in the CI workflow; only CodeQL holds a write
  scope (`security-events`).
- Dropped the unused `pre-commit` dev dependency and its transitive packages.
- Repository rulesets (GitHub settings, not part of the source tree): `main`
  takes changes only through a pull request with five required checks and
  signed commits; `v*` tags cannot be moved or deleted.

### Internal

- SARIF output is validated against the official 2.1.0 schema in CI.
- Commit Lint checks the pull request's own commits; free-form kebab-case scope.
- CLAUDE.md contract anchors are checked by a test instead of a deletion guard.
- Release gate: `tests/test_release.py` keeps CHANGELOG, `uv.lock` and the
  README roadmap in step with the version in `pyproject.toml`.

## [0.1.0] — 2026-09-15

### Added

- Fact store (`ascc.store`): `Fact` + `FactRepository` ABC with mandatory clock
  injection, `InMemoryFactRepository`, and `JsonlFactRepository` (append-only
  JSONL, payload schema v1). stdlib-only — no database driver imports.
- Per-method TTL policy: expiry marks a fact stale and never deletes it, so
  provenance survives. Method / max-confidence / TTL / volatility table is in
  CLAUDE.md.
- `--store PATH`: persists bridge facts and replays them into later runs.
  Output-neutral by contract — SARIF bytes are identical with and without the
  flag. A store-only write failure exits INTERNAL (70) rather than warning.
- Cross-run identity resolution: cluster keys carried in from prior runs but
  absent from the current input are surfaced as ghost members instead of being
  silently dropped.
- SARIF export exposes cluster and ghost membership as
  `properties.cluster_members` / `properties.ghost_members`; both are omitted
  when empty and never materialise as extra `results[]` entries.
- Store reads degrade instead of failing: malformed endpoint records are
  dropped and an unreadable store emits a warning, leaving correlation intact.

### Fixed

- CLI failure paths are printed literally instead of being parsed as Rich
  markup. Paths containing bracketed segments previously produced truncated
  output or a MarkupError.

### Internal

- CI skips the `core.hooksPath` invariant — it guards a working copy, not a
  fresh checkout.
- Documentation guard allows one class name that appears only as a cited case
  study.
- Removed two stray trailing lines from `scripts/claude-md-step6.sh`.

## [0.1.0-rc] — 2026-08-23

### Added

- Scanner parsers for Trivy, Prowler and Checkov behind a `sniff()` dispatch registry.
- Resource-centric identity resolution with confidence tiers and a Union-Find identity bridge.
- SARIF 2.1.0 export: `to_sarif(run)` as a pure function with deterministic `results[]` ordering.
- CLI flag `--output PATH` with atomic write (`os.replace`) and an explicit exit-code contract.
- Byte-level determinism guarantees, pinned by a golden baseline and a hash-seed matrix in CI.
