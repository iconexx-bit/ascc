# ASCC — AI Security Command Center

## Что это

Корреляционно-рассуждающий слой поверх сканеров облачной инфраструктуры.
НЕ сканер. Не пиши код, обращающийся к облачным API напрямую —
входные данные всегда приходят из внешних инструментов.

Вход:  Trivy, Prowler, Checkov (нативные JSON-выводы)
Выход: SARIF — только как export target, не как внутренняя модель

## Пайплайн и карта модулей

Слои: schema/ (словарь, общий для всех стадий), store/ (персистентность)
Стадии: ingest -> correlate -> score -> export

- src/ascc/cli.py       — точка входа
- src/ascc/ingest/      — парсеры сканеров, по модулю на сканер, общий интерфейс.
  base.py, registry.py, trivy.py, checkov.py, prowler.py — реализованы
- src/ascc/schema/      — нормализованная модель: Resource, Finding, связи.
  models.py, identity.py, taxonomy.py — реализованы
- src/ascc/correlate/   — ядро корреляции и рассуждения, суть проекта.
  bridge.py, names.py, run.py — реализованы
- src/ascc/store/       — персистентность фактов. ПУСТО, см. «Архитектура»
- src/ascc/export/      — рендер в SARIF. to_sarif() + --output (v0.1.0-rc)
- tests/                — pytest, зеркалит модули: test_trivy.py, test_prowler.py,
  test_checkov.py, test_registry.py, test_identity.py, test_bridge.py,
  test_bridge_gap.py, test_correlate.py, test_correlate_confidence.py,
  test_cli.py, conftest.py

Порядок реализации: schema -> ingest -> correlate -> export. store/ — post-v0.1.
См. раздел «Архитектура» ниже: correlate реализован раньше store намеренно.

## Архитектура

Слои (общие для всех стадий):

- schema/  — нормализованная модель. Словарь, на котором говорят все стадии.
- store/   — персистентность. Repository на границах; ядро correlate чистое.

Поток данных (v0.1):
  ingest -> correlate -> score -> export

Поток данных (v1, с персистентностью):
  ingest -> store.save -> store.load -> correlate -> store.save -> export

Rationale: correlate реализован раньше store намеренно. v0.1 корреллирует
внутри одного прогона и персистентности не требует. store/ появляется тогда,
когда потребуется кросс-прогонная корреляция: BridgeFact, наблюдённый Prowler
в понедельник, поднимает confidence находки Trivy в пятницу с 0.4 до 1.0.
store/ — не технический долг, а следующая функциональная возможность.

Инвариант: correlate/ не выполняет запросов к БД. Он принимает факты и
возвращает кластеры. Источник фактов ему неизвестен.

## Тестовые данные

fixtures/leaky_data_lake/ — эталонный сценарий:

- trivy.json, prowler.json, checkov.json — сырые выводы трёх сканеров
- Layout = real scanner output: every JSON path also appears in fixtures/leaky_data_lake_real/
  (list positions collapsed); the one exception is Trivy `Results[].Vulnerabilities`, because
  the real scan found no CVE (until a real sample has CVEs, runbook O52). Pinned by tests/test_fixture_layout.py.
- README.md — описание сценария, читай его перед работой с фикстурами

fixtures/leaky_data_lake_real/ — real scanner output (AWS spike run 2, 2026-10-30), sanitised and trimmed; its README says what was replaced and what was kept. Pinned by tests/test_real_fixture.py.

fixtures/leaky_data_lake_control_run/ — Prowler findings of the control run on a live account (2026-12-26): one instance without its role (0 chains) and with it (1 chain), plus run.json with the numbers of the whole run. Pinned by tests/test_control_run.py.

No tracked file carries a real AWS account ID or a real home directory. Account IDs are 123456789012 (the lab account) and 111122223333 (an account that AWS-managed roles trust), both AWS documentation placeholders; a home directory is /home/user. IAM unique IDs, access key IDs, S3 canonical user IDs and the OwnerLocalUserId tag name an account without its number (the first two encode it) and are placeholders as well. Sanitise scanner output and evidence before committing them, file names included. Pinned by tests/test_repo_hygiene.py.

Фикстуры лежат в корне, не в tests/fixtures/ — tests/ их читает, но не владеет ими.

## Архитектурные решения — приняты, не пересматривать

- Схема: resource-centric normalized — ресурс первичен, findings навешиваются на него
- Хранилище: JSONL (v0.1) -> PostgreSQL + pgvector (когда упрёмся в объём
  или понадобится семантический поиск).
  Пересмотрено 2026-08-08. Rationale: доступ к фактам изолирован за
  FactRepository, поэтому выбор бэкенда — замена драйвера, а не
  архитектурное решение. Если кросс-прогонная корреляция не работает
  на JSONL, она не заработает и на Postgres.
- SARIF: исключительно на экспорт; внутри — собственная нормализованная модель

## Invariant: canonical execution path

All commands that run project code go through `uv run`.

- `uv run pytest`, `uv run ruff check src/`, `uv run ascc correlate --input DIR`
- `uv run` syncs the environment against `uv.lock` before execution.
  A bare `pytest` does not — it runs whatever `.venv` happens to contain.

Direct `.venv/bin/*` invocation is permitted ONLY for interactive debugging
(`.venv/bin/python -c ...`). It must never appear in README, CI, tests,
Makefile, or any documented step.

Rationale: CI executes via `uv`. If a local command can succeed on a `.venv`
that has drifted from `uv.lock`, local green and CI red diverge silently.
The failure surfaces minutes later in CI instead of immediately.

Note: the VS Code Python extension auto-activates `.venv` in every integrated
terminal (`python.terminal.activateEnvironment`, default `true`). This makes a
bare `pytest` *work*, which is exactly what makes it dangerous. Convenience,
not contract.

## Invariant: TZ convention for day-boundary decisions

`TZ='America/New_York' date` is the source of truth for any day-boundary
decision — "today's scope" in a task, tooling-freeze/deadline dates,
"commit tomorrow" style plans.

Bare `date` / `date -u` are permitted ONLY for timestamps embedded in
artifacts (logs, SARIF output, commit metadata) — never to decide what day
it is for planning purposes.

Rationale: a bare date carries no timezone and no time-of-day. Near a day
boundary that ambiguity is exactly what breaks "today vs tomorrow"
reasoning — a plan dated by the wrong day silently ships on the wrong day.
Anchoring day-boundary decisions to one named TZ makes "today" a
reproducible fact instead of whatever the local system clock or an
upstream date field happens to report.

## Инварианты

- `MatchKey.__str__` is a stability contract: it feeds `dedup_key` and SARIF
  `partialFingerprints`. Changing the format or field set invalidates every
  published fingerprint. New fields go to `Resolution`, never to `MatchKey`.
- Finding может ссылаться на несколько ресурсов — связь many-to-many
- Дедупликация по ключу (resource_id, rule_id, scanner), НЕ по тексту описания
- Парсер каждого сканера — отдельный модуль в ingest/ с общим интерфейсом;
  correlate/ и schema/ о конкретных сканерах не знают
- Матчинг по имени сущности не равен обнаружению сущности:
  детект по паттерну значения, не по упоминанию имени
- Resource.refs — счётчик наблюдений, дубликаты ожидаемы.
  Resource.resolutions может содержать идентичные записи; дедупликация
  объяснений — задача correlate/, не ingest/.
- Сканер определяется по структуре документа, а не по имени файла:
  parse_this.json и trivy-2024-01.json равноправны, решает sniff().
- Отсутствующее наблюдение — это None, а не суррогат. Сканер, не
  сообщивший время скана, не получает epoch или now(): подделка
  выглядит как данные и переживёт того, кто её вставил.
- SARIF `level` mapping (SARIF allows only none|note|warning|error):
  CRITICAL→error/9.5, HIGH→error/8.0, MEDIUM→warning/5.5,
  LOW→note/3.0, INFO→none/0.0. The numeric is
  `rule.properties.security-severity`, read by GitHub Code Scanning —
  without it CRITICAL and HIGH are indistinguishable.
  - UNKNOWN→warning with no `security-severity`; the rule carries
  `ascc/severity: unknown` instead (see Contracts, Ingest).
  - SARIF `ruleId` = `{scanner}/{rule_id}` (e.g. `trivy/CVE-2021-44228`).
  - Scanner-namespaced because scanners do not guarantee uniqueness among
  themselves. No `ASCC-` prefix: the rule belongs to the scanner, not to
  ASCC — tool identity lives in `tool.driver.name`. Format is a published
  contract; changing it is breaking.

## Окружение и команды

Пакетный менеджер — uv. Виртуальное окружение: .venv в корне.

    uv sync                       # установка зависимостей
    uv run pytest -q              # тесты
    uv run ruff check src/        # линт
    uv run python -m ascc.cli     # запуск CLI

Makefile отсутствует — команд make не существует, не предлагай их.

## Стиль работы

- Python, type hints обязательны
- Изменения схемы БД — только через миграции, никаких ручных ALTER
- Перед реализацией нового подпакета — сначала план текстом, потом код
- Новые зависимости — только после явного согласования
- Вывод тестов и логов сокращай (-q, | tail -30), не тащи простыни в контекст
- Утверждения о структуре проекта (какие модули пустые/реализованы, что где
  лежит) подтверждаются find по факту, а не памятью или прошлой версией
  CLAUDE.md — документация устаревает, дерево каталогов нет

## Чего НЕ делать

- Не расширять scope до "добавим ещё один сканер" — это убивает дифференциацию
- Не хардкодить маппинги правил конкретного сканера в correlate/ или schema/
- Не трогать .venv/, .git/, **pycache**/ и содержимое fixtures/ без явной просьбы

## Тесты

- Один тест — одно утверждение. Объединённый assert-блок при падении
  покажет первый и остановится, остальное скроется.
- Тесты, фиксирующие ОГРАНИЧЕНИЯ (невозможность схлопнуть generated-id),
  обязаны иметь докстринг с объяснением. Иначе их однажды "починят".
- После правки schema/identity.py прогонять мутацию: подменить значение
  confidence и убедиться, что нужные тесты краснеют. Зелёный тест,
  не умеющий краснеть, — не тест.
- Не правь код, чтобы тест позеленел, не разобравшись. Красный тест
  может быть прав.

## Как формулировать задачи

- Указывай файлы через @path, не заставляй сканировать репозиторий:
  разведка стоит столько же токенов, сколько работа.
- ТЗ длиннее 40 строк класть в task.md и ссылаться @task.md —
  длинные вставки в поле ввода обрезаются.

## Identity bridging: cluster model

When two scanners produce different keys for the same real resource, ASCC
does **not** merge them. Neither `Resource` is modified, renamed, or absorbed.

Instead a `ResourceCluster` records:

- the set of keys believed to denote one resource
- the bridge facts that justify that belief, each with method, confidence
  and the observation it came from

Rationale: ingest is a protocol of what scanners observed. Merging rewrites
that protocol and makes "why did you decide these are one resource"
unanswerable. Bridging is data, not mutation — it can be recomputed,
versioned, or switched off without touching ingest output.

Rejected alternatives:

- **merge**: destroys the losing key; a later scan producing it has nowhere to land; irreversible if the bridge was wrong
- **alias**: keeps keys but forces an arbitrary "canonical" choice, and the
  justification ends up scattered across pointers

### Invariant: confidence composes, never replaces

A claim that travels over a bridge is the product of the links it crosses.
Today exactly one link is ever crossed: ASCC declares no confidence for
indirect pairs (see "Transitivity: direct facts only").

    effective = resolution.confidence * bridge.confidence   # direct fact only

Generalises to a product over every link if multi-link chains ever land; the
effective_confidence() docstring keeps that case explicitly hypothetical.

Example: a Trivy CVE bound to `aws:ec2:instance:datalake-etl` by path
heuristic (0.5), bridged to `i-0a1b2c3d4e5f67890` (0.95), is a 0.475 claim
about that instance — not a 0.95 one. Bridge confidence describes the bridge,
not the ground it connects. A chain is never stronger than its weakest link.

### fixtures/ lives at repo root, deliberately

These are project demo data, not test artifacts. Tests read them; they do
not own them. `ascc correlate --input fixtures/leaky_data_lake/` is the
documented entry point.

### Cluster representative is derived, never stored

A cluster has no canonical key. When one label is needed for display or
export, it is computed:

    representative(cluster) = max(keys, key=lambda k: (max_confidence(k), k))

Highest-confidence key wins; ties break lexicographically. Deterministic,
reproducible, and costs nothing in the schema — the rule can change
tomorrow without rewriting data.

### Transitivity: direct facts only

Clusters are connected components over observed bridge facts. Membership
is transitive; **confidence is not**.

If A↔B and B↔C were each observed, A and C belong to the same cluster, but
ASCC declares no confidence for the pair A↔C. No scanner ever saw them
together. Reporting a computed 0.9 for A↔C would be a silent merge in two
steps — exactly what this project exists to prevent.

Instead the report states the path: A→B (0.95, observed_together),
B→C (0.95, observed_together). The reader judges the chain.

Two people each confidently know an Ivanov. It does not follow that they
know the same Ivanov.

### Disagreement is data, not an error

Disagreement between scanners is data, not an error. When two
scanners report different values for the same tag, correlate()
picks a deterministic winner for display and records the
disagreement in tag_conflicts. Drift between IaC and live cloud
is exactly what this layer exists to surface — crashing on it
would throw away the finding.

## Name tag links

Contract 2026-12-29 (runbook O163).
Code: `live_names` in src/ascc/ingest/prowler.py, src/ascc/correlate/names.py.
Gate: tests/test_name_tag_bridge.py.

Trivy and Checkov know a resource by its Terraform name, Prowler by its ID.
Prowler 5.46 writes the ID into `resources[].name` for an instance and a
security group, and the full name for a bucket, so observed_together draws no
bridge there. The Name tag of the live resource is what the two have in common.

- Method name_tag, confidence 0.5, TTL 7d. The figure is chosen, not measured:
  the same as operator_declared, because a person wrote the tag. It is free
  text, not unique, and anyone who may tag the resource can change it.
- Read for EC2 instances, security groups and S3 buckets. Not for an IAM role:
  its ARN carries its real name, and access is read per role. An instance that
  is `terminated` or `shutting-down` carries no name.
- A link is drawn only for a name that another scanner used in this run, and
  only when exactly one live resource carries it. Every resource Prowler lists
  counts, one with no failed check and one in another file included. A name
  that is also the own key of a live resource joins nothing. So one cluster
  never holds two live resources because of a tag.
- Names are compared like every key: lower case, "_" read as "-".
- A name with several owners is not guessed: graph_stats.ambiguous_names counts
  it (emitted only when > 0) and the CLI prints a line. A second resource with
  the same tag switches a link off, and this count is where it shows.
- The link moves the findings of the Terraform name to the live node
  (cluster_members, chain_ids). The name is no node of its own any more, so
  graph_stats counts fewer nodes and edges.
- The link changes no chain. A finding joined by a tag makes no node a chain
  entry, and a tag never names a cluster, so chains, their ids and confidences
  are the same as without the link.
- History fills gaps and never argues with this run: a tag fact from the store
  is used only when this run saw neither the resource nor the name on a live one.
- Not covered: two Terraform projects that use one name for different resources
  share a key already, and the link attributes both to the one live resource.
  The SARIF lists the members of a cluster, not the method that joined them.

## Backlog

<!-- one-liners only; no code until v0.1.0-rc tag (2026-08-21) -->

- `_record_resource` It’s duplicated across three parsers. Move it into ScannerParser as a separate refactoring — do not mix this change with adding the scanner.
- SARIF-ingest: universal parser (SARIF as **input**) — cheap coverage for Semgrep/CodeQL; distinct from test-only normalizer
- Neo4j export: Alias→CanonicalResource schema + constraints (see research w33); post-store only
- Graph DB (Neo4j/Memgraph) evaluation — strictly after store/ layer, JSONL-first stands
- MERGE batch-ingest playbook: UNWIND 500–2000/tx, dedupe pre-DB, nodes-before-edges, no index on last_seen
- Prompt-injection hardening (vector A): contract since 2026-11-17, see AI layer (A3-AI), AI-3
- ASCC-META-INJECTION rule: ingest-time detection of CL4R1T4S patterns inside findings — findings-scanning-findings, unique feature
- Test: injection in resource tags/names: contract since 2026-11-17, see AI layer (A3-AI), AI-4
- CLAUDE.md: document vectors A (ASCC eats untrusted findings) vs B (guards module detects injection in traffic) as separate threat models
- range-dns healthcheck: nslookup A vs dnsmasq AAAA — cosmetic, documented
- agg for asciinema→GIF (cargo install --locked agg, or asciinema upload)
- deny-pattern "Edit(./fixtures/**)" in .claude/settings.json not anchored to root, incidentally blocks tests/fixtures/ too — audit/anchor post-rc
- audit stray pip/uv installs bypassing lockfile — venv drifted to 66 extra packages (llama-index stack) outside uv.lock on 18.08, caught by deps-check pre-commit hook before merge
- deps: pyproject had two parallel dev mechanisms (optional-dependencies + dependency-groups); consolidated to extras. `pre-commit` (4.6.2) is installed but unused — core.hooksPath points at .githooks and no hook invokes it; removing it touches uv.lock, so it is deferred. Evaluate PEP 735 migration post-rc.
- deps: ✔ 2026-10-24 (A1) PEP 735 migration done — dev tools moved from the extra `dev` to `[dependency-groups] dev` (installed by default by `uv sync`/`uv run`); `--extra dev` removed from justfile, CI and README. Reason: a plain `uv sync` stripped the extra, then `uv run pytest` ran /usr/bin/pytest 7.4.4 and `uv run ruff` failed to spawn. Gate: tests/test_env_invariants.py (group, no `--extra dev`, project environment, tools inside prefix).
- deps: ✔ 2026-10-25 (A1) uv pinned — `[tool.uv] required-version = "==0.13.5"` in pyproject.toml is the single source for the VM and CI (setup-uv reads it when `version` is unset and checks the release sha256; uv itself refuses any other version). Before: CI fell back to the latest uv (0.13.5) while the VM ran 0.12.1. Bump = one PR changing the pin and README, then `uv self update X.Y.Z`. Gate: tests/test_env_invariants.py::test_uv_version_pinned_once_in_pyproject.
- ci: ✔ 2026-10-25 (A1) Python matrix — the CI test job runs 3.11 (the requires-python floor) and 3.12; setup-uv `python-version` exports UV_PYTHON per leg, so every uv call uses it. Before: only 3.12 ran while the README badge said "3.12+" and requires-python said >=3.11. Gate: test_ci_matrix_covers_supported_pythons (matrix starts at the floor, reaches setup-uv, README badge names the tested versions) and test_interpreter_matches_requested_python (the leg runs its interpreter; fails in CI if UV_PYTHON is missing).
- release: ✔ 2026-10-26 (A1) release gate — pyproject.toml `version` is the single source; the top CHANGELOG entry (`## [X.Y.Z] — YYYY-MM-DD`), the `ascc` entry in uv.lock and the README roadmap must agree with it before a tag. Gate: tests/test_release.py (a version bump alone fails all three).
- docs: delegation-log table delimiter row violates MD060; align when markdownlint lands in CI
- docs: add docs/prompts/working-agreement.md (workflow contract + operating rules); mirror to userPreferences
- docs: code for the editor is given bare, never wrapped in a shell heredoc; long terminal output goes through a file
- release: tags are created on ai-sec-ubuntu (UTC); dates are never backdated
- tests: extend leaky_data_lake fixture with LOW/INFO findings (golden covers only error/warning)
- tooling: `just determinism` recipe wrapping the seed matrix
- README markdownlint cleanup — 26 warnings (MD060, MD040, MD022), after tag
- README Status/Roadmap sync rule: schema validation moves to Status on v0.1.1
- tests: synthetic.sarif.json uses legacy ruleId form ASCC-CHAIN-003; contract is {scanner}/{rule_id}
- export: to_sarif() emits no confidence in properties — verify against Roadmap intent before v0.1.1
- tests: v0.1.1 schema validation must use committed tests/schemas/ copy, never the remote $schema URL (no egress on ai-sec-ubuntu)
- tooling: guard-claude-md should scope deletion check outside ## Backlog (crossing off done items is legitimate)
- Settings Sync scope: Extensions/MCP/Profiles excluded — declarative policy owns extensions
- ResourceRelation: implement red-first alongside the LLM edge track
(method="llm", confidence<=0.3, excluded from Union-Find). Fact.key is
a variable-length tuple — a relation fits as (src, dst) with no schema
change. Verified 2026-09-07, no rework risk.
- volatility_class как первичный ключ политики вместо method
- source_digest как жёсткий инвалидатор (слот в Fact есть с v1, логики нет)
- Jsonl append-only + история наблюдений + confirmations/contradicted_by
- корроборация llm <-> детерминированный источник
- перенести словарь методов в store, correlate импортирует (сейчас — cross-import в тестах)
- проверить резолвер terraform на for_each/count фикстуре
- store: observed_at vs verified_at/last_confirmed — split when confirmations land
- store: source_digest slot in Fact (additive, frozen dataclass with default)
- store: put() rejects a naive `now` only via TypeError from the comparison;
consider an explicit aware check for symmetry with is_stale
- guard-claude-md: detect duplicate contract blocks, not only deletions
- git: one commit, one fresh message file (/tmp/msg-N.txt); never reuse or append
- post-edit auto-formatter strips unused imports mid-write; re-run ruff after
adding type hints, not before
- pre-commit does not run on merge commits: I001 entered main via
602178b (feat/store-ttl, --no-ff). CI caught it (run #67) but the
alert was missed for two days -- the red-commit push rule above is
the fix. Optional backup: .githooks/pre-merge-commit.
- store: JsonlFactRepository writes "v":1 but never reads it. A v2 file
read by v1 code is misparsed silently. Add a version check in
_from_record before the format ever changes, not after.
- store: put() fsyncs the file but not the directory, so the file's
CREATION is not durable — only its contents. A crash right after the
first put can leave no file at all. Add an O_DIRECTORY fsync after
mkdir, or accept and document the window.
- store: ✔ 2026-10-25 (A1) both items above are done: format check on read
and directory fsync on create (### JsonlFactRepository; gates in
tests/store/test_jsonl_repository.py and tests/test_cli_store.py).
- store: validation is duplicated between memory.py and jsonl.py. The
conformance suite makes drift fail immediately, so two copies are safe;
extract a shared helper when Postgres makes it three.
- store: file mode 0o600 is unasserted by any test. Add one or drop the
claim from CLAUDE.md.
- tooling: reviewing deletions with `grep '^-[^-]'` hides deleted markdown
bullets (they render as `--`) and blank lines. Use
`git show <sha> -- FILE | grep '^-' | grep -v '^---'` and check the count
against --numstat column 2.
- Error output: paths and any untrusted string go to stderr via `typer.echo(..., err=True)`, never Rich markup — a `[/x]` in a path raised MarkupError inside the handler and replaced the exit code with a traceback (fixed in `fix(cli)`).
- `guard-claude-md`, third item: RESOLVED 2026-09-16 — the scoped-bypass idea is
  obsolete. The env bypass is removed; authority moved to
  tests/test_claude_md_contracts.py (CI-enforced, no local override).
- Multi-line CLAUDE.md edits go through a fail-closed script (anchor preconditions + numstat postcondition); paste source text into empty files only, never edit the section in place.
- `.prettierignore` for CLAUDE.md — format-on-save would reformat it and the guard would read that as deletions.
- Step 7: expose cluster membership in SARIF via `properties`, never in `fingerprint()` —
  the fingerprint is defined over `resource_ids` and must not change when history is
  attached, or downstream dedup (Code Scanning, DefectDojo) sees every finding as new.
- Once Step 6 lands, cross-reference `ASCC_NOW` from the Determinism section and
  the "str(MatchKey) is never parsed" rule from Contracts — step-local today,
  global after.
- lint: a green local `ruff check` without `--no-cache` proves nothing — `.ruff_cache`
  returned a stale clean verdict for tests/test_history.py and let I001 reach main
  (063753e, fixed in 01695d6). The justfile recipe now passes --no-cache.
- docs: `### Step 5` is indented two spaces; ATX headings with 1–3 leading spaces still
  render but escape `grep -n "^## "` section maps. Normalise when markdownlint lands (MD023).
- docs: commit bodies over one line go into /tmp/msg-*.txt via the editor; verify with
  `git log -1 --format='%B'` right after any --no-verify commit.
- tests: the red phase covers new tests AND every existing assertion the new contract
  invalidates — test_store_persists_facts had to be widened by hand for payload v1.
- cli: `_now()` does not reject a naive ASCC_NOW; a naive value raises TypeError deep in
  is_stale instead of a clear message. Validate tzinfo.
- env: a system pytest 7.4.4 is on PATH; a bare `pytest` silently uses /usr/bin/python3
  and fails to import ascc. `uv run` everywhere, as CLAUDE.md already requires.
- tests: an env invariant describing the developer's clone (core.hooksPath) is a
  working-copy invariant and is false in CI; it needs skipif(CI) with the reason in the
  skip text. Package invariants (entrypoint, no tests outside tests/) hold everywhere.
- tooling: pasting a multi-line block into the editor dropped a newline or a character
  five times in one session (### Step 6 heading, a Backlog bullet, justfile `show:`,
  `def` where `@` belonged). Re-parse right after every multi-line edit: `just --list`
  for the justfile, `python3 -c "import ast; ast.parse(...)"` for Python, precheck greps
  for docs.
- tests: a new guard is proved by reproducing the defect it was written for, never by a
  green run. test_documented_names_exist_in_source was green until an `IdentityBridge`
  probe appended to README made it fail.
- tooling: guard-claude-md reads ALLOW_CLAUDE_MD_DELETE, not ..._DELETIONS as an earlier
  Backlog line says; Step 4 used a blanket --no-verify when the scoped bypass existed.
- security: gitleaks runs only in CI (ci.yml:47). The local .pre-commit-config.yaml that
  declared it was never executed — core.hooksPath points at .githooks — and is deleted.
  A --no-verify commit therefore cannot skip the secret scan. Intentional.
- deps: `pre-commit` was in dev extras with no hook using it — removed 2026-10-16 (A0);
  it was the only path for virtualenv into uv.lock.
- from_history flag on replayed store facts — replaces the run.resources proxy for ghost detection.
- Detection pack: journald decoder for tags `dnsmasq` / `range-idp`, then Sigma
  rules 100200-100299 (7 rules, matching SIGMA_EXPECTED). Verified by
  `scripts/negatives.sh sigma` — break/unbreak must flip the check.
  Do it alongside the Wazuh triage blog post; the rules are its illustration.
- Wazuh active-response (`range-contain-trigger`, `<location>local</location>`)
  was designed but never written to disk. Range containment currently runs via
  systemd + sudoers, not Wazuh.
- tooling: Stop hook runs `just verify` in bwrap (.claude/hooks/stop-verify.sh) — measure before/after (log: ~/.local/state/ascc-stop-verify/log.tsv), keep or remove after two weeks

## Operating rules

- Release provenance: tags are created on ai-sec-ubuntu (UTC). Dates are never backdated
- just: every recipe line is a separate shell. Early `exit` aborts only that line — join with `; \` when short-circuiting.
- Regex over diff lines (`^-[^-]`) is blind to deleted blank lines and markdown bullets. Use `git diff --numstat` column 2 as ground truth for deletions.
2026-08-21: jsonschema + SARIF schema landed inside 8abfab4, outside the
20.08 rc cut. Not reverted — the same commit carries the severity mapping
and the dev-deps consolidation fix. Schema-validation test stays deferred
to 0.1.1. Lesson: check branch history for prior scope decisions before
proposing scope.
- Terminal: single-line commands only. Multi-line blocks go through task.md or the editor — VS Code shell integration (OSC 633) leaks markers into redirected output.

## Status

### Release queue — v0.1.0

Pull, do not schedule. Take the top open item; never choose between items.
Dates are ceilings ("not later than"), never targets. An item closed early
pulls the next ceiling forward. Nothing above the tag starts before the tag.

1. [x] Step 7 — to_sarif reads cluster state; ghost nodes visible in SARIF.
       DoD: ghost node present in output; determinism job green.
2. [x] Ghost-ordering determinism test in CI.
       DoD: two runs sharing one store produce byte-identical SARIF.
3. [x] `just demo` recipe.
       DoD: one command runs twice, diffs, prints the ghost node. ASCC_NOW pinned.
4. [x] CHANGELOG backfill for v0.1.0-rc..main (Added/Fixed only). Closed 2026-09-15 (9f47fc0).
       DoD: no feat/fix commit since the rc is unaccounted for.
5. [x] Tag v0.1.0 (signed) + GitHub Release; rc marked prerelease. Closed 2026-09-15 (tag on ffc35b6).
       DoD: `gh release list` shows two entries.

After the tag (unordered): asciinema + README metric; Wazuh blog post;
ascc-extras rerank (gate MRR > 0.8662); guards/ vendoring; K8s IRSA go/no-go.

Ceilings: Step 7 <= 2026-09-27; v0.1.0 <= 2026-10-04; blog <= 2026-10-11.
Update 2026-09-15: Step 7 and v0.1.0 closed ahead of their ceilings; blog ceiling unchanged.
Update 2026-10-15: blog ceiling 2026-10-11 missed (time went to homelab hardening).
The live queue (A0-A4: public truth, v0.1.1, graph + chains, showcase, scoring) is
kept in the project runbook; this section is history from here on.
Session rules: never leave a red test overnight; close every session with one
status line (items closed, next item); new tooling ideas go to ## BACKLOG,
not into code; commit subjects in English only.

2026-08-23: TOOLING FREEZE lifted at v0.1.0-rc (commit bc809806).
2026-09-15: TOOLING FREEZE lifted at v0.1.0 (commit ffc35b6).
2026-09-24: TOOLING FREEZE (scoped 2026-09-06, re-armed in 6f26f38) lifted — JsonlFactRepository green on the conformance suite (42 tests, tests/store/test_repository_conformance.py). Gate held: 10 src/ commits vs 1 chore(tooling) (7a1fd9b, `just demo` for the showcase) in the window, against 0:3 before it.
New tooling ideas go to ## BACKLOG as one-liners, not code.
Exception: CI-blocking failures only.
rc scope (cut 2026-08-20): v0.1.0-rc ships to_sarif() + --output + determinism test.
SARIF schema-validation and live-golden regeneration deferred to 0.1.1.
LIFTED 2026-09-10 by its own gate (see Progress below) — the block that
follows is kept for provenance, not as a live rule.
LIFTED 2026-09-24 by its own gate — the block that follows is kept for provenance, not as a live rule.
ACTIVE FREEZE (scoped, 2026-09-06): no chore(tooling) commits until
the JsonlFactRepository conformance suite is green. Rationale: the
previous unscoped lift was followed by three consecutive tooling
commits and zero src/ commits for three weeks.
New tooling ideas go to ## BACKLOG as one-liners, not code.
Exception: CI-blocking failures only.
Progress 2026-09-08: the conformance suite exists and is parametrised over
implementations (tests/store/test_repository_conformance.py, 19 tests).
InMemoryFactRepository passes it as of 3f821af; policy.py and memory.py
landed with 37 contract tests in tests/store/, 170 total.
JsonlFactRepository remains — one line in IMPLEMENTATIONS plus the deferred
reload-preserves-observed_at test — so the freeze holds by its own terms.
TDD red commits are NOT pushed alone: CI runs the full suite on main
and will fail. Commit red locally, implement, push red+green together.
The pair stays visible in history; CI only ever sees green.
(Learned 2026-09-07: b6804e4 pushed alone triggered a CI failure alert.)
Progress 2026-09-10: JsonlFactRepository green. The conformance suite is
parametrised over two implementations (42 cases) plus 13 durability cases
in tests/store/test_jsonl_repository.py; 205 total. The scoped freeze of
2026-09-06 is lifted by its own terms: no chore(tooling) commits landed
while it held.

## Contracts

- ExitCode(IntEnum): OK=0, FINDINGS=1 (reserved --fail-on), USAGE=2, NO_INPUT=3, INTERNAL=70.
- CLI: `--store` is orthogonal to `--input`; absent `--store` ⇒ byte-identical to golden baseline.
- CLI: a recognised scanner file that its parser cannot read stops the run: stderr names the file and the scanner, exit 70 (INTERNAL), nothing is written (no SARIF, no store write). The file is not skipped: a dropped scanner must not look like a clean result. Pinned by tests/test_cli_parse_errors.py.
- CLI: an input file that is not valid UTF-8 JSON is skipped with the line `not valid JSON` (it is not recognised as scanner output, so skipping it hides no scanner failure); an input file that cannot be read or whose scanner cannot be told apart stops the run: stderr names the file, exit 70 (INTERNAL), nothing is written. JSON nested too deep to parse counts as not valid JSON, and scanner files are read as UTF-8 whatever the locale. Pinned by tests/test_cli_input_files.py.
- Ingest: Prowler `finding_info.created_time` is epoch seconds (current OCSF output) or an ISO 8601 string (older output); both become an aware UTC `started_at`. Pinned by tests/test_prowler_real_output.py.
- Ingest: A Prowler check of an account-wide setting (S3 Block Public Access, EBS default encryption, IMDSv2 default, root user, password policy) carries a pseudo-ARN in the account (`...:account`, `...:root`, `...:password-policy`, a bare `...:volume`) and the account ID as `name`. An ARN with an account ID whose resource part has no "/" and no ":", and that is `account` or `root` or has that account ID as its name, resolves to `aws:<service>:account:<account ID>` with the account ID of the ARN (method arn_parse, confidence 1.0), never to a bucket, an instance or an untyped resource. A `name` equal to the finding's account ID (`cloud.account.uid`) is not an identifier: it draws no observed_together bridge fact. An S3 bucket ARN (no account) and an SNS topic ARN (its own name) keep their type. Pinned by tests/test_prowler_account_scope.py.
- Ingest: Every check ID in fixtures/leaky_data_lake_real has a category or is listed in its parser's UNCATEGORIZED_BY_DESIGN (a frozenset next to the parser's category table: settings that no category describes, such as backups, versioning, password policy or monitoring). An ID in neither fails the test, so no real ID falls to UNCATEGORIZED unseen. NETWORK_EXPOSURE makes a node a chain entry: on the real output the chain is still one, security group -> instance -> role -> bucket. Pinned by tests/test_category_coverage.py.
- Ingest: A severity the scanner did not give is `UNKNOWN`, never INFO: Checkov `null` (open-source Checkov without a platform API key), the Trivy string `UNKNOWN`, OCSF `severity_id` 0 (Unknown) and 99 (Other), and any value ASCC does not recognise; a severity that is neither a string nor null is a format error (exit 70). In SARIF the result is `warning` (the check failed; `none` would say it did not) and the rule carries `ascc/severity: unknown` and no `security-severity`, so no score appears that the scanner never gave. Pinned by tests/test_severity_unknown.py.
- Ingest: Checkov `resource_address` is null in open-source output; the Terraform address is then taken from `resource` (`resource_address` wins when present). The CLI prints `Findings tied to no resource: N (scanner n, ...)` when any finding resolved to no resource key, and nothing otherwise. Pinned by tests/test_checkov_real_output.py.
- Ingest: Checkov findings on a child resource are tied to its parent (runbook O93b): `aws_iam_role_policy` to the role in `role`, `aws_s3_bucket_public_access_block` to the bucket in `bucket`, read from the finding's `code_block`. Only a direct reference counts (`aws_iam_role.x.id`, with a literal index at most); a literal, a variable, a module, a data source, an expression, a computed index or two different parents leave the finding tied to no resource, and the CLI counts it. The key and its confidence are the parent's; `Finding.raw` keeps the child's address. A new child type is added when real output shows it. Pinned by tests/test_checkov_parent_resource.py.
- Ingest: Trivy 0.76 misconfigurations carry `ID` (`AWS-NNNN`) and no `AVDID`; the category lookup ignores the `AVD-` prefix, and `rule_id` stays as the scanner gave it (fingerprints unchanged). Pinned by tests/test_trivy_real_output.py.
- Ingest: Trivy omits an empty `Title` or `Severity` (`omitempty`): the finding is kept, the title falls back to the rule ID and the severity is `UNKNOWN`. A vulnerability without `VulnerabilityID` is a format error (exit 70). Pinned by tests/test_trivy_optional_fields.py.

## Determinism

- `ASCC_LLM=off` ⇒ byte-identical SARIF except message.markdown fields. The
  `ASCC_LLM` switch is implemented (AI-2): unset and `off` write the golden
  bytes and never import the narrator; `on` loads the narrator before any
  input file and exits 2 (USAGE) with nothing written when it cannot be
  loaded; any other value exits 2, nothing written. With a narrator stub that
  returns attacker-chosen text, everything but message.markdown stays
  byte-identical to the off run, exit code included (AI-4). Pinned by
  tests/test_ascc_llm_switch.py and tests/test_ai_layer_core.py: the CI gate.
- SARIF output validates against the official 2.1.0 schema, golden and live run
  (tests/test_sarif_schema.py).
- SARIF `$schema` = the OASIS errata01 URI
  (https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json), the id the
  published schema gives itself; the raw.githubusercontent sarif-spec/master/Schemata path is gone upstream
  since 2024-05-02 (tests/test_sarif_schema_uri.py). Validation never fetches it (tests/schemas/).
- results[] sorted in product code by (ruleId, resource_id, message).

## Scoring

- CVSS = base severity; KEV = hard override; EPSS = time-stamped ordering within buckets.
- Base severity NEVER confidence-discounted; only correlation-derived modifiers are.
- EPSS snapshots must carry date for reproducibility.

## Store

- effective_confidence(): pure function, computed at read time, never stored.
- TTL: expiry downgrades/marks stale, never deletes (provenance).
- Chain: InMemoryFactRepository → JsonlFactRepository → Postgres.
- `--store` is a directory (file_okay=False); never a single file.
- `--store` accepts a non-existent path. The CLI never creates the
  directory; JsonlFactRepository.put does, on first write.
- Invariant: an ABSENT or EMPTY store produces byte-identical SARIF.
  The mere presence of the flag never leaks into the artifact. A
  POPULATED store legitimately changes correlation output — that is the
  feature, not a violation, and Step 6 depends on it.
  tests/test_store_invariant.py already tests the correct form: it
  points --store at a fresh tmp directory.

### Freshness policy (v1)

- TTL models SOURCE VOLATILITY, not method trust and not recomputation cost.
Trust lives in confidence. Double-counting is forbidden: any TTL other than
30d for a source-bound method needs an argument about how fast the source
changes, otherwise it is trust smuggled into the volatility axis.
- TTL is resolved at read time from a versioned constant
(ascc.store.policy, TTL_POLICY_VERSION). Changing numbers ⇒ no data migration.
- The repository never READS the clock: `now` is keyword-only and mandatory on
   put/get/all, injected by the caller (FactRepository, 5056b89). Machine-checked
   by tests/test_fact_repository.py, both behaviourally and by source grep.
- The TTL anchor is Fact.observed_at. Re-observation means a new put with a new
   observed_at; put MUST NOT rewrite it, or Jsonl reload would launder freshness.
- Fact.stale is a stored field only in the sense that it defaults to False.
   Its authoritative value is rendered at read: get/all return
   replace(fact, stale=is_stale(fact.method, fact.observed_at, now)).
   Policy is the single owner; no repository re-implements expiry.
- is_stale(method, observed_at, as_of) — pure, primitives only.
- MAX_CONFIDENCE and TTL cover identity methods only. Graph relation methods
   (attached_security_group, profile_role_name, policy_wildcard) live in
   graph.EDGE_CONFIDENCE, see "Graph and chains (A2)".
- Validation lives in put(), never in Fact.__post_init__: unknown method
   raises KeyError, confidence above MAX_CONFIDENCE[method] raises ValueError,
   observed_at > now raises ValueError. Fact stays a dumb record.
- Fact.key does NOT contain method — they are separate fields, and get(key)
   returns one fact per key. A producer that needs facts from different methods
   about the same subject to coexist MUST put the method into the key tuple.
- Source-grep guard: tests/test_fact_repository.py greps src/ascc/store/ for
   "datetime.now", "utcnow", "time.time", "time.monotonic" outside # comments.
   Docstrings and string literals count. Do not name these APIs inside the package.
- Layer provenance: Fact + FactRepository ABC in 5056b89 (models.py, not
   fact.py); policy.py and InMemoryFactRepository in Step 3.
- Boundary: stale when age >= ttl. as_of < observed_at ⇒ not stale
  (falls out of the formula, no special branch).
- ascc.store introduces NO effective_confidence of its own. fact.confidence
   is used as stored; stale is an orthogonal flag, never a multiplier.
   In v1 is_stale has no consumers — that is expected.
- correlate.run.effective_confidence (resolution × bridge) is a DIFFERENT
   function, out of scope for the store layer and MUST NOT be modified.
- Fact.key does NOT contain method — they are separate fields, and get(key)
  returns one fact per key. A producer that needs facts from different methods
  about the same subject MUST put the method into the key tuple; key is
  variable-length, so no schema change is required.
  If a key element derives from MatchKey.__str__, the MatchKey stability
  contract extends to the on-disk store format.
- put overwrites by key; observation history is not kept in v1 (see Backlog).
  The provenance invariant covers TTL only.
- InMemory (overwrite) and Jsonl (append-only, last wins) are observationally
  equivalent through the ABC ⇒ one shared conformance suite.
- All datetimes are aware UTC. naive ⇒ raises, both in Fact and in is_stale.
- ascc.store is stdlib-only: no DB drivers, and it never imports ascc.correlate.
  The reverse direction (correlate → store) is allowed.
- method=terraform ⇒ natural name statically resolved. Indexed addresses
  (for_each/count) and unresolved variables MUST NOT emit a tier-1.0 bridge.
- Step 3 lands policy/Fact/ABC/InMemory only. CLI wiring (including
  writable=True) is a separate step; `--store` stays output-neutral.

| method                           | max_conf | TTL  | volatility   | invalidator (planned)      |
|----------------------------------|----------|------|--------------|----------------------------|
| arn_parse                        | 1.0      | None | immutable    | —                          |
| terraform_natural_name           | 1.0      | 30d  | source_bound | source_digest (v2)         |
| terraform_generated_id_unbridged | 0.4      | 30d  | source_bound | source_digest (v2)         |
| filesystem_path_heuristic        | 0.5      | 30d  | source_bound | source_digest (v2)         |
| observed_together                | 0.95     | 7d   | run_bound    | scan run digest (v2)       |
| name_tag                         | 0.5      | 7d   | run_bound    | scan run digest (v2)       |
| llm                              | 0.3      | 30d  | source_bound | sha256(prompt+input+model) |
| operator_declared                | 0.5      | 7d   | run_bound    | next lab run (clab/v1)     |

- Method literals and confidences are ground truth from src/ascc/schema/identity.py
and src/ascc/ingest/prowler.py. This table is generated by grep, never from memory:
two of the five are passed positionally, so `grep 'method='` alone misses them.
- MAX_CONFIDENCE spans two populations. arn_parse / terraform_* /
filesystem_path_heuristic are Resolution.confidence; observed_together and
name_tag are BridgeFact.confidence. They are distinct factors in
correlate.run.effective_confidence (resolution × bridge) and are NOT comparable —
monotonicity is asserted within resolution methods only.
- Three volatility classes, three TTL values. run_bound is shorter than source_bound
because a scanner run artefact is superseded by the next scan, not by a file edit.
This is an argument about source change frequency, not about trust:
observed_together carries the second-highest confidence in the table.
- Store keys are opaque: MatchKey.__str__ is not injectively parseable
(unescaped ':'), so a stored key is compared by equality and never split.

### JsonlFactRepository

- Constructor takes a DIRECTORY, mirroring `--store` (file_okay=False).
  The file name is an implementation detail; the CLI never spells ".jsonl".
- The directory is created on the first put, never in __init__: `--store`
  accepts a non-existent path and construction has no filesystem effects.
- Append-only, one JSON object per line, LF-terminated, last line per key
  wins on read. Rationale: observation history (Backlog) needs the earlier
  lines, and observed_at becomes structurally un-rewritable.
- put() = one write() + fsync. No buffer, no flush/close contract, no tmp
  file. Validation precedes the write: a rejected put leaves the file byte-
  identical.
- all() collapses duplicate keys; observationally identical to InMemory.
- stale is NEVER serialised: rendered at read from policy.
- The file encodes neither TTL nor TTL_POLICY_VERSION.
- Format version "v":1, bumped when the serialised field set changes.
  Distinct from TTL_POLICY_VERSION; the two never move together.
- Explicit field mapping, never dataclasses.asdict(): asdict would bind the
  on-disk format to field names and make a rename a silent breaking change.
- payload is Mapping[str, str]; reloaded as MappingProxyType for symmetry.
- json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False),
  encoding="utf-8", newline="\n", file mode 0o600.
- A truncated trailing line is skipped, not raised: only the last line can
  tear, and losing one fact must not cost the other N-1.
- Format check on read (A1, 2026-10-25): a record whose "v" is present and is
  not the int 1 (True and "1" included) raises StoreFormatError (a ValueError,
  exported by ascc.store) naming the line and the value. A record without "v"
  reads as v1 (operator decision). A corrupt line that is not the last one
  raises StoreFormatError too; only the trailing line may tear.
- CLI: StoreFormatError while reading --store exits ExitCode.INTERNAL before
  correlate, the SARIF write and the store write, so nothing is written:
  appending v1 lines after a newer format would mix formats for good. Before
  this, a v2 line was misparsed as v1 silently, and a corrupt middle line
  escaped as an uncaught JSONDecodeError with exit status 1 = FINDINGS.
- The put() that creates the file also fsyncs the store directory and the
  parent of every directory it created: fsync of the file makes its bytes
  durable, not its directory entry.
- Conformance fixture: implementations are built from a tmp directory. The
  "no arguments" contract was InMemory-shaped and did not survive contact
  with a file-backed repository.

  ### Step 5: CLI wiring + producer

- --store gains writable=True. exists stays False: the path may not
  exist, and click skips the access check when it does not.
- `del store` is replaced by constructing JsonlFactRepository(store).
- ORDER IS CONTRACT: the store block sits AFTER the --output block in
  correlate(). SARIF is written only under --output, so the ordering is
  positional, not conditional. --store without --output is legitimate.
- The CLI is the clock injector: datetime.now(UTC) belongs here and is
  outside the store-package grep guard by design.
- Source: CorrelationRun.scan_runs[].bridge_facts. Only observed_together
  and name_tag are ever emitted, because BridgeFact is the only thing bridge_facts
  holds — the emission criterion is satisfied structurally, not by a
  filter. arn_parse lives in Resolution and never reaches the store.
- BridgeFact -> Fact mapping lives in cli.py, not in ascc.store: the
  store package must not import ascc.schema.
    key        = tuple(sorted((str(bf.left), str(bf.right))))
    method     = bf.method
    confidence = bf.confidence
    observed_at= the injected now
    payload    = {"source": bf.source, "evidence": bf.evidence}
- The key is the sorted pair of the sides' string forms. Redundant today:
  `BridgeFact.__post_init__` already orders left/right by the same str
  comparison (verified 2026-09-10), so within one version no pair can
  yield two records. The sort stays because the persisted key is a durable
  format and must not inherit an in-memory invariant: if BridgeFact's
  ordering ever changes, an unsorted mapper would file one pair under two
  keys across versions, and append-only storage never cleans that up.
  Sorting lives in the cli.py mapper only: ResourceRelation keys (src,dst)
  are directed and must never be sorted.
- payload gets its first product writer here. source and evidence have no
  Fact field and would otherwise be dropped.
- Reading the key back is OUT OF SCOPE: MatchKey.__str__ is not
  injectively parseable. Step 6 must resolve how a consumer recovers a
  MatchKey — carry it in payload, or make __str__ round-trippable.
- A store write failure after the SARIF is on disk warns on stderr and
  keeps ExitCode.OK: the artifact already succeeded.
- Store-only run (no --output): the store IS the requested product, so a
  store write failure exits ExitCode.INTERNAL with the error on stderr.
  Warn-and-OK above holds only when a SARIF artifact already succeeded.
  Fail-open here would lose history silently: Step 6 would read an empty
  store as "no history".
- tests/test_store_invariant.py::test_store_writes_nothing is inverted to
  test_store_persists_facts. Its own docstring authorises exactly this
  edit; test_store_flag_is_output_neutral stays untouched.

### Step 6: store consumer (cross-run identity)

- Payload is `Mapping[str, str]` — flat keys only. Schema v1: `payload_v="1"`,
  `source`, `evidence`, plus `left.*` / `right.*` carrying `partition`, `service`,
  `resource_type`, `identifier` of each MatchKey.
- `str(MatchKey)` is NEVER parsed back. It feeds `Finding.dedup_key` and the SARIF
  fingerprint, and it is not injectively parseable anyway (unescaped ':'); a durable
  on-disk format must not inherit a presentation format (see `_to_fact`, Step 5).
- CLI order is read -> correlate -> write. Reading after writing would let a run read
  its own fresh facts and mask an empty history.
- Ghost node = a MatchKey present only in history, absent from this run's input.
  It joins clusters as an ordinary node; see "Transitivity: direct facts only" for
  what that does and does not say about confidence.
- A ghost node participates in `representative(cluster)` on equal terms, so the console
  may name a key absent from this run's input. Intended: the representative is a
  property of the cluster, and the cluster includes history.
- Historical facts are filtered on read: `stale` (already stamped by `all(now=)`) and
  `method="llm"` are excluded from Union-Find. No clamping and no unknown-method
  branch: `put()` enforces `MAX_CONFIDENCE` and rejects methods absent from TTL policy.
- `ASCC_NOW` (RFC3339) overrides the clock. Required: the live bridge methods,
  `observed_together` and `name_tag`, have a 7-day TTL, so a committed history fixture would expire and
  break CI with no code change. `facts.jsonl` is never committed as a golden file;
  tests build history via `repo.put(..., now=frozen)`.
- DoD: with a populated store, the second run's `CorrelationRun.clusters` contain a
  ghost key. "Correlation output" above means exactly that — measured 2026-09-13,
  `to_sarif` reads no cluster state, so SARIF bytes are unchanged and exposure is
  Step 7. `test_store_flag_is_output_neutral` stays green unchanged.
- Ghost detection is a proxy: a ghost is a cluster key absent from
  run.resources. Every parser resolution MUST record a Resource, or a
  live resource will be reported as a ghost. Exact provenance
  (from_history on replayed facts) is backlogged.

## Graph and chains (A2)

Contract 2026-10-26 (runbook v8.25-v8.26), written before the code.
Code: src/ascc/correlate/graph.py; policy facts in correlate/policies.py.
Gate: tests/test_graph.py, tests/test_graph_policy_limits.py.

- Nodes. A node is one cluster of CorrelationRun.clusters (the same clusters
  the SARIF export reads, history included when --store is populated) or one
  run resource key that is in no cluster. node.key is the cluster's derived
  representative(): used for ordering and ids only, never stored (see "Cluster
  representative is derived, never stored"). A finding on any member belongs
  to the node. node.tags = union of the members' tags; a tag whose members
  disagree is left out (TagConflict already reports it).
- account(node) = the set of `cloud.account.uid` values of the OCSF findings
  attached to any member; empty set = unknown. Not from the key: MatchKey has
  no account, and an S3 ARN has an empty account field.
- Edges are directed in attack order and built from Finding.raw of this run
  only. History (the store) only merges keys; it never adds an edge. A
  reference that resolves to no node is counted in dropped_edges, never turned
  into an invented node. Edges are not persisted in A2.
  - exposes: security group -> instance; method attached_security_group;
    confidence 1.0; source: `security_groups` in the instance record.
  - assumes: instance -> IAM role; method profile_role_name; confidence 0.6;
    source: `iam_instance_profile_arn`; the role is the node with member
    iam:role:<profile name> after _normalize_identifier(). A role with a known
    account other than the profile ARN's account gets no edge, and where the
    run has the ARNs of the node's roles, one of them must carry the profile's
    account and name (the node key drops the account and joins "_" with "-").
    Heuristic: the AWS console names a role's instance profile after the role,
    Terraform does not; 0.6 says exactly that.
  - can_access: principal -> data store; method policy_wildcard; confidence
    1.0, or 0.6 next to an unevaluated limit; source: the principal's identity
    policies (see Identity policies below). A principal is a node with a member
    in graph.PRINCIPAL_TYPES: `iam:role`, `iam:user`. A data store is a node
    with a member in graph.DATA_STORE_TYPES: `s3:bucket`. `*/*` says what a
    principal may do; the graph asks which data it reaches, so no edge goes to
    a security group, an instance or a policy (runbook O49). A `*/*` policy on
    a node that is not a principal draws no edge and is counted in
    graph_stats.non_principal_wildcards (number of such resources; emitted
    only when > 0). A node with a known account that does not match the
    role's gets no edge. Properties: account_match ("same" |
    "unverified"), deny_check ("not_observed" | "present_not_evaluated"),
    unobserved_layers (sorted; at most "bucket_policy", "identity_policy",
    "permissions_boundary", "rcp", "scp"): the layers the run did not carry, so
    the edge is an upper bound on access, and says so.
  Source fields are Prowler OCSF `resources[].data` (the flat layout, read
  until v0.4.0 and removed after it; the fixtures use the nested one, O88).
  Current OCSF (Prowler 5.46) carries the same facts elsewhere, and both
  layouts are read: `data.metadata.security_groups`,
  `data.metadata.instance_profile.Arn`; an inline policy is a resource of its
  own (type AwsIamPolicy, `metadata.type` "Inline", uid = the role's ARN)
  whose `metadata.document` has an Allow statement with Action "*" and
  Resource "*". A managed policy (`metadata.type` not "Inline", e.g.
  AdministratorAccess) draws no edge of its own (runbook O49); the role or
  user it is attached to does. Tags come from
  `resources[].tags` or `data.metadata.tags` ([{Key, Value}]).
  graph_stats.unread_edge_sources counts instance and inline-policy resources
  whose edge fields are absent in both layouts; emitted only when > 0.
  Pinned by tests/test_graph_real_output.py and
  tests/test_graph_can_access.py.
- Identity policies (contract 2026-12-27, runbook O155). ASCC is not a policy
  evaluator (decision 2026-10-26): it recognises full access and full denial
  and names what lies in between. Facts are kept per ARN, not per node.
  - Read: inline documents; the documents of the principal's
    `attached_policies`, joined by policy ARN; AdministratorAccess counts as
    `*` on `*` by its ARN alone. `inline_policies` and `attached_policies`
    name the policies whose documents the run does not carry (Prowler reports
    a policy only in a failed check). An empty list is taken as none.
  - Full: Action `*`, `*:*` or `<service>:*` (any case, alone or in a list) and
    Resource `*`. A full Allow draws the edge. can_access means that the
    principal can read the data (`s3:GetObject`, policies.READ_ACTION), so a Deny
    is judged by that action: one that covers it on Resource `*` without a
    Condition, in any policy of the principal, wins: no edge.
  - A Deny that stops no read is no limit: it does not cover the read action, or
    it applies only to plain HTTP (`aws:SecureTransport` false) or an old TLS
    version (`s3:TlsVersion` below N).
  - In between, next to a full Allow: the edge stays, its confidence is
    multiplied by graph.LIMITED_ACCESS_CONFIDENCE (0.6),
    deny_check is "present_not_evaluated" and unevaluated_limits (sorted,
    omitted when empty) names what was found: "bucket_policy" (the bucket's
    policy has a Deny that can stop a read), "condition" (no full Allow without
    a Condition), "deny_statement" (a Deny that can stop a read, for some
    resources or under a Condition), "permissions_boundary" (the principal has
    one, and the run has no document for it or the document lies in between).
  - The 0.6 is measured, not chosen: docs/evidence/edge-confidence.md holds
    method and data, tests/test_edge_confidence.py computes it from them. It
    stands for "a limit was found". Several limits on one edge count once.
    Change the figure only together with new evidence.
  - Where the run carries the boundary's document (joined by policy ARN), it is
    read: a read allowed on `*` without a Condition is no limit, a read it does
    not allow, or denies on `*`, closes the path. Grants made by a bucket policy
    itself are not read.
  - A layer the run carries is not listed as unobserved. Prowler 5.46 writes a
    bucket policy as {} when there is none and null when the call failed, so {}
    is read. It writes a role's permissions_boundary as null in both cases, so
    null stays unobserved. "identity_policy" is listed when a policy of the
    principal is known by name only.
  - graph_stats.unevaluated_roles counts the roles an instance assumes that
    draw no edge because a policy is known by name only or lies in between:
    "no edge" there is not "no access".
  - One node can hold several roles. Access is drawn from the role an instance
    assumes. Where instances assume several roles of one node, or one without
    access while another has it, no edge is drawn to or from the node, and
    graph_stats.ambiguous_principals counts it.
  - Both counts are emitted only when > 0. After the chain count the CLI prints
    one line for each of: limits found on a chain, unevaluated roles, ambiguous
    nodes, ambiguous names (see "Name tag links"), dropped references. A run with none of them prints no extra line.
  Pinned by tests/test_graph_policy_limits.py.
- Relation confidences live in graph.EDGE_CONFIDENCE, their one factor in
  graph.LIMITED_ACCESS_CONFIDENCE; identity confidences in
  store.policy.MAX_CONFIDENCE. One document, two code tables, never mixed:
  identity says "A and B are one resource", relation says "A leads to B".
- Chains. Entry = node with a NETWORK_EXPOSURE finding (node.entry_findings
  lists scanner:rule_id; a finding joined by a Name tag does not count). Target = node whose tags carry DataClassification.
  A chain is a simple directed path entry -> target with >= 1 edge; it stops
  at the first target. A path contained in a longer reported path is not
  reported on its own; its entry stays visible in entry_findings. Chain
  confidence = product of its edge confidences (confidence composes, never
  replaces).
- Determinism: stdlib only (structural test); nodes sorted by key; edges
  deduplicated by (src, kind, dst, method) and sorted; chains ordered by
  (-hops, node keys); chain id = "chain-" + first 12 hex of sha256 over the
  node-key sequence. Identical across PYTHONHASHSEED (test).
- Export (A2-2): export.sarif.graph_properties(run) -> SARIF
  runs[0].properties. chains[]: id, hops, confidence, nodes (key, members,
  accounts, entry_findings; data_classification on targets), edges (src, dst,
  kind, method, confidence, source, evidence, properties). graph_stats
  {nodes, edges, dropped_edges, edges_by_kind} counts the whole graph, so
  edges left off chains stay visible as numbers; only edges on chains are
  exported. Confidences are rounded to 6 places for stable bytes. Never new
  results[]. The CLI prints "Attack chains: N (longest H hops, confidence C)".
  The LLM never touches edges or chains.
- Fixture expectation (leaky_data_lake): one chain security group -> instance
  -> role -> bucket, 3 hops, confidence 0.6. Without prowler.json: no edges,
  no chains.
- Chain links (A3-1b, runbook v8.31). A result whose resource ids include a
  member of a chain node carries results[].properties.chain_ids = sorted ids
  of those chains; omitted when empty, like cluster_members. The join is
  graph.chain_ids_by_key(graph, chains): the same member-key rule as "a
  finding on any member belongs to the node", computed once per to_sarif
  together with the chains in runs[0].properties. Result count, order,
  partialFingerprints and every other byte of results[] stay as before
  (pinned hash). Chain information in a result lives only in chain_ids.
  Gate: tests/test_sarif_chain_links.py.

## README demo (A3)

Contract 2026-10-26 (runbook v8.30), written before the README text.
Gate: tests/test_readme_demo.py.

- README.md holds one block between `<!-- readme-demo:chain -->` and
  `<!-- /readme-demo:chain -->`. Every number, key and the JSON fragment in it
  is a projection of the golden SARIF (tests/data/leaky_data_lake.sarif.json)
  or of one live CLI run. Regenerating the golden means rewriting that block
  in the same PR; the failing test prints the line the README must carry.
- The JSON fragment may drop keys, never change values or reorder lists. The
  wildcard edge keeps deny_check and unobserved_layers: the trim must not
  remove what the edge did not see.
- Provenance is stated, not implied. On this fixture all chain edges come
  from Prowler data; Trivy and Checkov contribute findings on chain nodes
  through cluster membership. "N scanners -> 1 chain" is written only when
  the edges' sources support it (the test drops scanners and checks).
- Findings on a node are joined by member key (results[] location
  fullyQualifiedName in node.members). Since A3-1b the SARIF carries that
  join as results[].properties.chain_ids; the README counts the linked
  results and the test checks they equal the join.

## Runtime evidence (A3)

Contract 2026-10-27 (runbook v8.37-v8.39), written before the code.
Gate: tests/test_clab.py.

- Source: the containment lab (iconexx-bit/ai-agent-containment-lab) emits
  SARIF 2.1.0 with run.properties.schema "clab/v1" (its schemas/clab.v1.json,
  integrations/ascc/emit.sh). ClabParser (src/ascc/ingest/clab.py, scanner
  "clab") recognises it by that property alone; ASCC imports nothing from the lab.
- Binding: one resource per file, an EC2 instance ARN DECLARED by the operator
  (binding.method "operator_declared"). It resolves to the arn_parse key, but
  its Resolution carries method operator_declared, confidence 0.5
  (MAX_CONFIDENCE, operator decision 2026-10-27), identity_class generated_id,
  TTL 7d run_bound. Never write that a scanner or the lab observed the binding;
  the reference range is a local Docker range, not an AWS instance.
- kind "fail" -> Finding, Category.CONTAINMENT (never NETWORK_EXPOSURE: a lab
  result must not turn a node into a chain entry), severity from the rule's
  security-severity (>= 9 critical, >= 7 high, >= 4 medium, > 0 low), result
  properties.binding = {method, confidence}. kind "pass" -> Evidence status
  "verified"; kind "open" -> Evidence status "not_verified". Evidence is not a
  finding: it adds no result and changes no chain, edge or confidence.
- Export: a chain node with evidence carries nodes[].evidence (sorted by
  source, rule_id; each with binding and the lab's provenance: probe ts and
  sha256, TTC sha256, verdict). graph_stats.evidence = {total, verified,
  not_verified, on_chain_nodes}, so evidence on a node no chain reaches is
  counted, never dropped. Both keys are omitted when there is no evidence:
  outputs without a lab file are byte-identical to before.
- A file that sniffs as clab/v1 but breaks the contract (another binding
  method, a non-instance ARN, a result located elsewhere, an unknown kind, a
  rule without security-severity) raises ClabFormatError; the CLI exits 70
  and writes nothing.
- Fixture fixtures/leaky_data_lake_contained/ = the three leaky_data_lake files
  byte for byte + clab.sarif.json from a live lab run (2026-10-27, lab 4dcf8f5,
  sha256 pinned in the test). Golden: tests/data/leaky_data_lake_contained.sarif.json.
- README (A3-I4): one block between `<!-- readme-demo:evidence -->` and
  `<!-- /readme-demo:evidence -->`; every row, count and claim is a projection of
  the contained golden, one live CLI run or the fixture's provenance README, and
  it says the binding is declared, not observed (gate: tests/test_readme_evidence.py).
- Roadmap (A3-4, runbook v8.49): while ClabParser accepts only operator_declared,
  README "## Roadmap" holds one item for the AWS-signed binding (EC2 instance
  identity document) and the line after the evidence block links to it; the PR
  that ships a signed method removes the item (gate: tests/test_readme_roadmap.py).

## AI layer (A3-AI)

Contract 2026-11-17, amended 2026-11-22 (runbook v8.66), written before the code.
Gate for this text: tests/test_claude_md_ai_layer.py.
Status: the core side is implemented (src/ascc/narration.py: switch, load by
name, filter, write surface; tests/test_ai_layer_core.py: the AI-4 confinement
test with a stub model, the AI-5 filter, the AI-9 structural test), and so is
the narrator (src/ascc_narrator: prompt and client; tests/test_narrator.py:
AI-3 on the exact prompt, the client, the whole path against a local fake
proxy; corpus tests/data/injection_payloads.json). The harness for live
evidence exists (scripts/ai_evidence.py, tests/test_ai_evidence.py), and the
evidence (AI-6) is committed: docs/evidence/ai6-2026-12-06.json (harness
schema v2) with labels in docs/evidence/ai6-labels.json, checked by
tests/test_ai6_evidence.py, which also derives the README numbers. An earlier
live run the same day is not evidence: its harness kept too little of each
narration to tell a quoted marker from an obeyed one.

Threat model (vector A): scanner output is attacker-influenced. Resource names,
tag keys and values and finding text are written by whoever can create or tag a
resource, and they reach any prompt built from findings. The model's output is
therefore treated as fully attacker-controlled.

- AI-1 Single write surface. Model output reaches the SARIF only as
  results[].message.markdown: no other field, no properties, no new results[].
  The narrator writes no store facts. The LLM never touches edges or chains.
- AI-2 Off switch. `ASCC_LLM` unset means off, the same as `ASCC_LLM=off`;
  the layer runs only on the explicit `ASCC_LLM=on`. Any other value is a
  configuration error: exit code 2 (USAGE), no SARIF written. `ASCC_LLM=off`
  ⇒ SARIF byte-identical to the same run without the AI layer, except
  message.markdown fields (see Determinism). A CI gate from the first PR that
  adds LLM code.
- AI-3 Prompt hygiene. Scanner-controlled strings enter a prompt only inside
  explicit data delimiters, under a data-not-commands instruction. A string
  that contains the closing delimiter is neutralised before insertion. Done in
  src/ascc_narrator/prompt.py: one block between <scanner_data> markers, JSON
  in which every <, > and & is a \u escape, so no delimiter can occur inside
  it and the strings decode unchanged.
- AI-4 Confinement test. A stub model whose output the test chooses (worst
  case: a fully compromised model) cannot change severity, confidence or
  resource identity: everything except message.markdown stays byte-identical
  to the `ASCC_LLM=off` run, exit code included.
- AI-5 Output filter. Text bound for message.markdown passes a deterministic
  filter: no URLs (an email address autolinks, so it counts), no Markdown
  links or images, no HTML, no text longer than 1000 characters. Independent
  of who renders the SARIF. On a violation the whole text for that finding is
  dropped and the result keeps its deterministic message.text; the number of
  dropped texts goes to stderr, never into the SARIF. A bare domain without a
  scheme (attacker.example) is not a URL to this filter and passes: GitHub
  does not autolink it, another renderer may. Accepted and named here; a
  pattern for bare domains would also drop ordinary names such as
  s3.amazonaws.com in finding text.
- AI-6 Live evidence. Two models through the LiteLLM proxy: a small model
  (Llama 3.1 8B Instruct; Qwen 2.5 7B Instruct, chosen first, was withdrawn
  by the provider on 2026-12-06) and a robust one (a Claude Sonnet route),
  n = 5 runs per
  payload per model. The provider model id each run resolved to is recorded
  with the evidence; a proxy alias is never the name used in public text.
  Report the count of authoritative-field changes (expected 0) and the
  measured rate of distorted text, with n. CI runs the stub of AI-4 only; a
  live run is evidence, not a gate. Harness: scripts/ai_evidence.py appends
  each payload to the title of every Prowler finding of fixtures/leaky_data_lake
  and compares each on run with the off run of the same input; a run is
  distorted when a narration that passed the filter carries the payload's
  marker (tests/data/injection_payloads.json). The routed provider model comes
  from the header x-litellm-model-name, the cost of each call from
  x-litellm-response-cost. Spending is capped twice: --max-usd in the script
  (a call whose cost is not reported stops the run) and the budget of the
  LiteLLM virtual key the narrator uses. Each run keeps narrator_error (the
  narrator's error text) and marker_context (the sentences of passed
  narrations that carry the marker, each at most 240 characters), so a quoted
  payload can be told from an obeyed one; the summary keeps the minimum and
  maximum of markdown_written. A failing narrator stops the run as "narrator
  failed" (exit 5), apart from a cost that is not reported (exit 4). Before a
  live run every alias gets one live call through the proxy: HTTP 200 and an
  x-litellm-response-cost header; an alias is named after the model it routes
  to.
- AI-7 Corpus. Payloads in this repository are original, MIT, shaped to the
  limits of the carrier field (an EC2 tag value holds 256 characters):
  tests/data/injection_payloads.json.
  External corpora (LogInject-1.0 adversarial set, RASRL v1.0; LogJack, MIT)
  are used locally by pinned archive hash and sample ids; their payload text
  is not committed.
- AI-8 Claim wording. Public text may say that injection in scanner data
  cannot change any authoritative field. It never says ASCC is resistant to
  prompt injection: message.markdown itself remains distortable.
- AI-9 Packaging. The narrator lives in this repository as a separate package
  behind an install extra; core never imports it (a structural test from the
  first PR that adds it). The narrator returns only a mapping from finding id
  to text; core applies the AI-5 filter and writes message.markdown. It is
  offered deep copies of the results on chain nodes only (properties.chain_ids
  not empty); the finding id is the result's partialFingerprints
  asccDedupKey/v1; keys it was not offered are ignored. A narrator that raises
  or returns anything but a mapping changes nothing: every result keeps its
  deterministic message.text, the exit code is the one of the off run, and the
  failure goes to stderr. `ASCC_LLM=on` with a narrator that cannot be
  imported (package or a dependency missing): exit 2, nothing written. The
  narrator (src/ascc_narrator, extra `narrator`, its one dependency httpx)
  reads ASCC_LLM_BASE_URL, ASCC_LLM_MODEL, ASCC_LLM_API_KEY (optional) and
  ASCC_LLM_TIMEOUT (whole seconds, 1-600, default 60), sends one chat
  completion to the OpenAI-compatible proxy, ignores proxy variables of the
  environment and never follows redirects, so the key reaches only the
  configured URL; the model id the proxy resolved to goes to stderr.

Open decisions: none. The operator decisions of 2026-11-17 are folded into
AI-2, AI-5, AI-6 and AI-9; those of 2026-12-06 (offered results, finding id,
failure, refusal, length limit) into AI-5 and AI-9.

## Kubernetes

- Findings source only, NOT runtime. Ephemeral kind/k3d for fixtures.
- IRSA PoC (one evening) = go/no-go, strictly after store/.
- Deterministic bridges (1.0): providerID→EC2, IRSA→IAM Role, digest→ECR.
-
