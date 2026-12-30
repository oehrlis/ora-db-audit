# Changelog

All notable changes to this repository will be documented in this file.

The format is based on Keep a Changelog.
This project adheres to Semantic Versioning.

## [Unreleased]

### Changed

- **Review lens: invariant INV-9** (`docs/review-lens.md`) - no coverage, PASS or
  audit-mode statement may be more favourable than the data read; a failed or
  unreadable part (setup, PDB switch, dictionary view) shows as FAILED or unknown.
  Added by the repo audit of 2026-12-29; the findings themselves stay in the
  maintainer's private register.
- **Review lens: INV-4 wording** - session-only settings such as
  `DBMS_METADATA.SET_TRANSFORM_PARAM(SESSION_TRANSFORM, ...)` count like
  `ALTER SESSION`; no code change.

### Fixed

- **`--help` connect example** - the TNS alias in the `--connect` example is now
  the generic `ORCLPDB1`, and the password is a `<password>` placeholder.

### Removed

- **`tasks/` and `.claude/aitk.toml` from version control** - maintainer work notes
  (open work, lessons, repo-audit register and reviews) are no longer part of the
  public tree; `tasks`, `CLAUDE.local.md`, `.claude/aitk.toml`, `prompts/` and
  `.mcp.json` are gitignored. The history keeps the last tracked state:
  `git show 1c8239f:tasks/open-work.md`. No effect on the tool or the release
  tarball.

## [1.11.0] - 2026-12-16

Noise signatures as a visible, counted filter; CIS labels per DB version;
fixes for `CDPATH`, the Python 3.6 baseline and free-text policy DDL in the
anonymiser. Report sections and bundle format are backwards compatible: a
bundle from an older version renders, section 7.6 then names the missing CSV.

### Added

- **`sql/27-noise-signatures.sql` and report section 7.6 "Noise Signatures"** -
  counts trail records per report-side noise rule instead of filtering them:
  N1 (internal `GRANT` from `SYS` to `SYS` on `ORA_TEMP_%`, `ET$%`,
  `SYS_MTABLE_%` - redefinition, statistics, Data Pump), N2 (DDL on Oracle Text
  internals `DR$%`, `DR#%`, `SYS_IOT_TOP_%`, `SYS_IL%`, `SYS_LOB%` in a schema
  that owns a `CTXSYS` domain index) and N3 (`SYS` maintenance of `WRI$_%`,
  `WRH$_%`, `WRM$_%`, `STATS_ADVISOR_%`). Two more classes are never noise:
  `N2-ALARM` - a `DR$`/`DR#` object in a schema without a text index, `SYS` and
  `AUDSYS` included - is reported as a finding at the top of the section, and
  `NEVER` - the trail itself, `USER$`, privilege, link, password and TDE
  catalogs, `MLOG$_%`, `AQ$%` - wins over every rule. `filterable = YES` only
  with `RETURN_CODE = 0`: a failed statement with a noise signature stays
  visible as a possible probe. The N2 schema list is derived per database
  (`DBA_INDEXES.ITYP_OWNER = 'CTXSYS'`), no fixed schema name. New use case
  UC-11 in `docs/usage.md`. The query needs `SELECT` on `DBA_INDEXES`.
- **Python 3.6 gate** - `scripts/check_py36.py`, `make lint-py36` and the CI job
  `lint-py36` compile and import every `tools/*.py` in a `python:3.6-slim`
  container. Negative test: a misplaced `from __future__` and a `dataclasses`
  import both fail the gate. This is the check that would have caught the
  v1.9.0 field failure on Oracle Linux 7 before delivery.
- **Repo audit routine** - `docs/review-lens.md` (crown jewels, invariants `INV-1` to
  `INV-8`, threat model) and `tasks/review-register.md` with stable finding IDs
  `RA-ora-db-audit-NNN`, set up by `/repo-audit --init`. The first run records the
  gate gaps (no secret scan in CI or pre-commit, `make lint` without Python and YAML)
  and the history-scan result as open findings. The first `--quick` run adds 24 findings
  (report `tasks/review-2026-10-10.md`); two are release blockers.
- **`.gitleaks.toml`** - gitleaks default rules plus OCI PAR URLs, real OCIDs, API key
  fingerprints and paths into a local customer share. Customer names are deliberately
  not part of it - a rule naming a customer would publish the name in this public repo.

### Changed

- **CIS labels per DB version** - CIS Oracle 19c v2.0.0 numbers the five
  Unified Audit controls 5.1.1-5.1.5 (5.2 is Traditional Auditing there), CIS
  23ai/26ai numbers them 5.1-5.5. `sql/00-setup.sql` derives `CIS_NUMBERING`
  from `v$instance.version`, `sql/17` adds a `cis_label` column, queries 17, 23
  and 24 state `# cis_numbering:` in their preamble, and the report labels from
  the bundle's version. The internal key stays 5.1-5.5, so older bundles still
  render (with the flat labels). Checked read-only on lab 19c (5.1.1-5.1.5) and
  26ai (5.1-5.5).
- **Section 8.1 suggests `ALTER AUDIT POLICY ... CONDITION` again** - each tuning
  suggestion now carries a full statement
  `ALTER AUDIT POLICY <name> CONDITION '(<existing>) AND (<new>)' EVALUATE PER <opt>;`
  (the policy's own `EVALUATE PER` from the DDL; `PER STATEMENT` plus a note if
  unknown). `docs/ai-analysis-rules.md` section 4, the report texts and the embedded
  AI prompt follow.
- **CI gitleaks job scans the full history** - after the history rewrite of 2026-10-14
  (RA-ora-db-audit-001) the job no longer limits the scan to the commits of the event.
- **Neutral host prefix example** - the customer-derived second host prefix in the
  comments of `sql/19-offpath-candidates.sql`, `tools/audit_report.py` and in
  `docs/configuration.md` is replaced by `^appsrv` (RA-ora-db-audit-007, partial).

### Fixed

- **Four queries failed with ORA-00904 and the collection reported them as done** -
  found in the lab run for this release (19.27 and 23.26.3), present since v1.8.0
  or earlier. Every affected bundle lacked these sections without any warning:
  - `sql/19-offpath-candidates.sql` and `sql/22-crit-pkg-executions.sql` ordered
    by an unquoted alias of a quoted lowercase column (`ORDER BY action_count`
    for `AS "action_count"`) - both releases
  - `sql/14-privileged-activity.sql` read `ORACLE_SUPPLIED` from
    `AUDIT_UNIFIED_ENABLED_POLICIES`; the column exists only in
    `AUDIT_UNIFIED_POLICIES` - both releases
  - `sql/10-top-objects.sql` read `UNIFIED_AUDIT_TRAIL.OBJECT_TYPE`, which exists
    from 23ai on - 19c only. `sql/00-setup.sql` now defines `UAT_OBJECT_TYPE`
    (`object_type` on 23ai/26ai, the literal `(n/a)` on 19c)

  The root cause of the silence: a failed statement still spools the CSV
  preamble, and the collection only checked that the CSV was not empty. It now
  looks for the `ORA-`/`SP2-` line, prints `FAILED - <error>` for that query,
  still writes the bundle for the queries that worked, and exits with **3**
  instead of 0. bats test with a fake `sqlplus`
  (`tests/bats/test-query-failure.bats`). After the fix: 27 CSVs, no error line,
  exit 0 on lab 19.27 (LABPDB1) and 23.26.3 (AUDITPDB1).
- **`bin/ora-db-audit.sh` aborted with `CDPATH` set** - `$(cd ... && pwd)`
  printed the directory twice when `CDPATH` matched, so `SCRIPT_DIR` held two
  lines. Path resolution in `bin/ora-db-audit.sh` and `scripts/bump_version.sh`
  now runs with `CDPATH` unset and `cd` output discarded; bats regression test.
- **Anonymiser kept policy DDL unchanged** - the schema type `KEEP_MULTILINE`
  (`policy_ddl` in `16_policy_ddl.csv`) was unknown and fell back to KEEP with a
  warning, so `WHEN` conditions with host names, user names and literals left
  the site verbatim. The data section is now scrubbed as free text: mapped
  values are replaced, `ON schema.object` names get pseudonyms, every other
  string literal except the `SYS_CONTEXT` namespace and attribute becomes
  `[REDACTED]` (finding RA-ora-db-audit-011).
- **Lesson L-01 / correction C-01 were wrong** - `ALTER AUDIT POLICY ... CONDITION` is
  valid Oracle syntax (lab 2026-11-25: 19.27 and 23.26.3, `CONDITION '...' EVALUATE PER
  INSTANCE` and `CONDITION DROP`). Only `ALTER AUDIT POLICY ... WHEN` is invalid.
  `tasks/lessons.md` L-01 rewritten, `tasks/corrections.jsonl` C-08 supersedes C-01.
- **`make test` failed where pytest is not installed for `python3`** (e.g. Homebrew
  Python). `test-pytest` now falls back to `uv run --with pytest` and says so; without
  pytest and without uv it still fails with an install hint.

## [1.10.2] - 2026-09-02

### Fixed

- **Generated reports switched line-length checking back on halfway through.**
  `render_report` opens the report with a file-level
  `markdownlint-disable MD013 MD033 MD060`, but three section renderers closed
  their own inner block with `markdownlint-enable MD013`. `enable` does not
  return to the previous state, it enables the rule outright - so from the first
  section table onward MD013 was active again against the file's own intent.
  Measured on the report of an existing bundle: **67 findings before, 5 after,
  56 of the 67 were MD013**.

  Replacing `enable` with a bare `restore` does **not** fix this - measured with
  markdownlint-cli 0.49.1, a plain `restore` reverts to the state at the start of
  the file and therefore drops the file-level disable as well. The inner blocks
  now use `markdownlint-capture` before the disable and `markdownlint-restore`
  after it, which restores exactly the captured state.

  Affects every report generated so far; regenerating is enough, no data change.
  The five remaining findings are unrelated template issues (blockquote spacing,
  emphasis used as a heading, one heading-level jump) and are not addressed here.

## [1.10.1] - 2026-09-02

### Fixed

- **`make dist-verify` did not check the new queries** - the required-files
  list still named only 23/24 plus the two standalone scripts, so a green
  `dist-verify` said nothing about `sql/25-policy-effectiveness.sql`,
  `sql/26-policy-effectiveness-cdb.sql` or `sql/standalone/README.md`. All
  three are now on the list. They were in fact present in the v1.10.0
  tarball - confirmed by inspecting the published release asset - but by
  luck of the `cp sql/*.sql` glob, not because anything verified it.

  Positive control: with `sql/25-policy-effectiveness.sql` moved aside,
  `make dist-verify` now exits non-zero and names the missing file; before
  the change it passed.

### Changed

- **Release assets rebuilt** - the v1.10.0 tarball was built at tag time and
  therefore predates the documentation commits that followed it
  (`CHANGELOG.md`, `tasks/lessons.md`, the markdownlint marker fix across the
  docs). No code or SQL differed. This release ships the current
  documentation state so a customer handover and the repository agree.

## [1.10.0] - 2026-09-01

Blind-spot reporting reworked from a row-per-user listing into a condensed
roll-up, plus the reverse view: policies that reach nobody.

### Added

- **`sql/25-policy-effectiveness.sql`, `sql/26-policy-effectiveness-cdb.sql`** -
  new queries answering the reverse question to the blind-spot report: not
  "who is unaudited" but "which enabled policy reaches nobody". A policy
  naming a dropped user, or a role without grantees, is enabled, looks
  correct in `AUDIT_UNIFIED_ENABLED_POLICIES`, and audits nothing. Queries
  23/24 structurally cannot surface this - a policy contributing no coverage
  is indistinguishable there from one that was never meant to.

  Grain is one row per policy x enablement form x entity, matching Oracle's
  own grain: a policy routinely has several rows (`BY GRANTED ROLE <role>`
  plus an additional `BY USER SYS` is the recommended pattern for
  privileged-activity policies), so "the scope of a policy" is not a single
  value. Verdicts: `ENTITY_MISSING`, `ROLE_NO_GRANTEES`, `NO_USERS` (findings)
  and `EXCLUSION_DEAD`, `EXCLUSION`, `ALL_USERS`, `OK` (context).

  Unlike 23/24 these queries deliberately do not filter out logon-only
  policies - whether an enablement resolves is independent of which actions
  the policy audits.
- **`tools/audit_report.py` section 7.5 "Policy-Wirksamkeit"** - renders
  25/26 with a verdict summary and a findings table. Oracle-supplied
  policies are excluded by default, same rationale as section 7.4.
- **Block E in `sql/standalone/blind-spot-*.sql`** - the same effectiveness
  model on screen, per container in the CDB script.
- **Block D, name-pattern grouping** in `sql/standalone/blind-spot-*.sql` and
  report section 7.4 - collapses the actionable blind spots by name pattern,
  so `APP_DEV_01` .. `APP_DEV_40` reads as one finding with one remedy
  instead of 40 rows. The CDB script adds a `PDBS` column showing in how many
  containers each pattern occurs.

  The pattern rule is deliberately conservative: only a trailing run of
  digits collapses to `*`, and only for a stem of at least 4 characters. A
  pattern below `grp_min` is not a group - its members fold back into an
  `(ungrouped)` count, so members plus ungrouped always equals the actionable
  total. New control variable `grp_min` (default 3, `0` disables block D).
- **Pseudonymised-bundle guard for block D** - grouping needs real account
  names. On an anonymised bundle every principal is `DBUSER_nnn` and all
  patterns are destroyed; grouping them would yield one meaningless catch-all
  group. `tools/audit_report.py` detects the anonymiser's own `DBUSER_NNN`
  token format and states that grouping was skipped, pointing at the
  standalone scripts, instead of printing the bogus group.

  Detection deliberately matches that exact token format rather than a ratio
  of pseudonym-shaped names: the anonymiser whitelists Oracle-maintained
  schemas, so pseudonyms are a minority of the rows even in a fully anonymised
  bundle, and the actionable subset can be smaller than any useful sample -
  while a bogus group needs only `grp_min` members to appear. Covered by a
  regression test.
- **`sql/23-blind-spot-pdb.sql`, `sql/24-blind-spot-cdb.sql`** - three derived
  columns, so the "which gap actually matters" rule exists in exactly one
  place instead of being re-implemented per consumer:
  - `account_class` - `CUSTOMER` / `ORACLE` (from `oracle_maintained`)
  - `login_enabled` - `N` when `account_status` contains `LOCKED`
  - `actionable` - `Y` when `BLIND_SPOT` **and** `CUSTOMER` **and**
    `login_enabled = Y`

  Additive change; the `# schema:` preamble is extended, existing columns and
  their order are unchanged.
- **Tests and fixtures** - `tests/python/test_blind_spot_rollup.py` (12 tests:
  only actionable rows listed, suppressed rows counted rather than dropped,
  matrix does not double-count, Python fallback for bundles without the new
  columns, block D grouping incl. threshold, container counting, conservative
  pattern rule and pseudonym guard) and
  `tests/python/test_policy_effectiveness.py` (6 tests: all verdicts, the
  Oracle-supplied exclusion, `EXCLUSION_DEAD` as context, missing 25/26).
  New fixtures `23_blind_spot_pdb.csv` and `25_policy_effectiveness.csv`.

### Changed

- **`sql/standalone/blind-spot-pdb.sql`, `sql/standalone/blind-spot-cdb.sql`** -
  rewritten from a row-per-user listing into a condensed roll-up. The previous
  version was a verbatim copy of the CSV query and produced ~250 screen rows
  on a mid-size database (~1000 CDB-wide), which buried the handful of
  accounts that need a decision. Now a single read-only PL/SQL block prints
  scorecard (A), container matrix (F, CDB only), coverage matrix (B),
  actionable blind spots (C), blind-spot groups (D) and policy effectiveness
  (E).

  Controlled by `bs_scope` (`ACTIONABLE` / `CUSTOMER` / `ALL`), `bs_max_rows`
  and `grp_min`. Every suppressed row is reported with its count and the
  switch that reveals it.
- **`tools/audit_report.py` section 7.4** - same block layout as the
  standalone scripts, so a screen run and a delivered report cannot disagree.
  Previously the section emitted a status-count table followed by every
  `BLIND_SPOT` row, silently cut off at `--top-n`. `EXCLUDED_EXCEPT` is now
  grouped by the policy the users are excepted from instead of one row per
  user.
- **Executive summary metric** - "blind spots" now reads
  `40 (davon handlungsrelevant: 4)`. The bare total was misleading: it is
  dominated by locked and Oracle-maintained accounts.
- **`bin/ora-db-audit.sh`** - queries 25 and 26 added to `QUERIES`.

### Fixed

- **All project Markdown: `markdownlint-disable` blocks closed with `enable`** -
  25 markers across 12 files (`README.md`, `docs/*`, `templates/*`,
  `tools/README.md`, `tasks/self-evolving-system.md`) now close with
  `restore`. `enable` re-enables rules the project config switches off, so
  every line after such a block was linted against a config this project does
  not use. `restore` reinstates the configured state.

  Rule lists on the marker are dropped, not carried over: `restore` takes no
  arguments. Verified with markdownlint-cli 0.49.1 - `MD033: false` in the
  config plus a closing `enable` (bare or with a rule list) reports MD033,
  while `restore` does not. The lint result across all 36 files is unchanged
  (0 issues before and after), so this is a correctness fix for future edits
  rather than a backlog of hidden violations.
- **`sql/standalone/*.sql` column alignment** - both scripts now `SET TAB OFF`.
  SQL*Plus defaults to `TAB ON` and replaces runs of spaces in output with tab
  characters, which broke the alignment of every table depending on the
  terminal tab stop.
- **`sql/standalone/*.sql` column overflow** - output columns are padded
  through a helper that truncates to width minus two, so at least two spaces
  of separator always survive. Previously a value exactly as wide as its
  column welded itself to the next one (`ORA$DICTIONARY_SNET_RPC_ACCESS` is
  exactly 30 characters), and `account_status` at up to 30 characters
  overflowed a 22-character column.
- **`sql/standalone/*.sql` missing blank lines** between output blocks when
  block C took its "no blind spots" path.
- **`tests/bats/test-from-bundle.bats` stale-fixture trap** - the sample
  tarball was rebuilt only when absent, so a developer with an old tarball
  silently tested an old fixture: new CSVs land in `sample_bundle/`, the suite
  still passes, and the sections consuming them are never exercised. It is now
  rebuilt when any fixture file is newer. The tarball is gitignored, so CI
  always built it fresh and only local runs were affected - exactly the case
  nobody notices.
- **`tests/bats/test-from-bundle.bats` toothless assertion** - the report test
  only checked that the file starts with a heading. It now asserts rendered
  content from the blind-spot and policy-effectiveness fixtures. Checking the
  section _headers_ would not have worked: both sections print their header
  plus a "not in bundle" note when the CSV is missing, so a header check
  passes even when the fixture never reaches the report (verified by removing
  the fixtures and confirming the test fails).
- **`sql/standalone/README.md`, `docs/usage.md`, `sql/README.md`** - close
  `markdownlint-disable` blocks with `restore` instead of `enable`. `enable`
  re-enables rules that `.markdownlint.json` switches **off**, so everything
  after the block is linted against a config the project does not use;
  `restore` reinstates the configured state. Measured with markdownlint-cli
  0.49.1: with `MD033: false` in the config, a document closed with `enable`
  (bare or with a rule list) reports MD033, one closed with `restore` does
  not.

## [1.9.4] - 2026-08-21

### Fixed

- **`bin/ora-db-audit.sh` `--help` / `-h` exits non-zero in CI** - `$ORACLE_HOME`
  inside the `usage()` heredoc was expanded by bash. Under `set -u`, this caused
  an "unbound variable" abort whenever `ORACLE_HOME` is not set (CI runners, minimal
  environments). Fixed by escaping: `\$ORACLE_HOME` so the literal variable name is
  printed in help text without expansion.

### Changed

- **`tools/audit_report.py`, `tools/audit_report_messages.py`** - replace all
  ASCII-escaped German umlauts (`ae`, `oe`, `ue`, `fuer`, etc.) with real Unicode
  characters (ä, ö, ü, für, ...) in all German report-output strings and AI prompt
  templates. Swiss German convention maintained: `ss` instead of `ß` unchanged.
- **`.gitignore`** - replace four individual `.claude/skills/<name>` entries with
  a single `.claude/skills/` glob; remove six previously tracked skill symlinks
  from the index (`markdown-doc`, `oracle-auth`, `oracle-datasafe`, `oracle-security`,
  `oracle-tde`, `simplify`). All skills under `.claude/skills/` are managed by
  `aitk` and are not part of this repository.
- **`.claude/aitk.toml`** - add `oracle` profile; update `initialized_at` timestamp.

## [1.9.3] - 2026-08-21

### Fixed

- **`sql/01-config.sql` audit-mode classification** - `V$OPTION 'Unified Auditing'
  = FALSE` means Pure Mode is off, not that Unified Auditing is unavailable. When
  `pure_mode = FALSE` but `audit_trail != NONE` or recent `AUD$` rows exist, the
  instance is in Mixed Mode and was incorrectly classified as `unsupported`. Fixed
  CASE logic: `uopt = FALSE` with active Traditional Auditing (`audit_trail != NONE`
  or `recent_aud_legacy_rows > 0`) now maps to `mixed`; only `uopt = FALSE` with
  `audit_trail = NONE` and no legacy rows maps to `unsupported`.
- **`docs/ai-analysis-rules.md` Section 6.2** - classification table updated to
  reflect the two-row `FALSE` case (MIXED vs NOT SUPPORTED) matching the SQL fix.

## [1.9.2] - 2026-08-18

### Added

- **`bin/ora-db-audit.sh --python PATH`** - explicit Python interpreter flag.
  Overrides auto-detection for all Python steps (`--anonymize`, `--report`,
  `--to-html`, `--ai`, `--export-siem`). Useful when the system `python3` is
  too old or absent, for example on Oracle DB 19c hosts or when targeting the
  Oracle 26ai bundled Python (`$ORACLE_HOME/python/bin/python`).

### Changed

- **Python auto-detection order** revised: `--python` explicit > `python3` in
  PATH > `python` in PATH > `$ORACLE_HOME/python/bin/python`. Previously
  `$ORACLE_HOME/python` was tried first, which could pick up a Python 2.x
  interpreter on older 19c hosts before the system `python3`.
- **`--check-requirements`** now shows the specific failure reason when
  `--python` points to a non-existent or non-executable path.

## [1.9.1] - 2026-08-17

### Fixed

- **`tools/audit_report_messages.py`** - remove `from __future__ import annotations`
  (SyntaxError on Python 3.6) and replace `dict[str, ...]`/`list[str]` built-in
  generic annotations with `typing.Dict`/`typing.List` for Python 3.6 compatibility.
- **`tools/audit_report.py`** - replace all built-in generic type annotations
  (`dict[...]`, `list[...]`, `set[...]`, `tuple[...]`) with `typing` equivalents
  (`Dict`, `List`, `Set`, `Tuple`). Fixes `TypeError` on Python < 3.9 when
  these annotations are evaluated at runtime.

### Added

- **`bin/ora-db-audit.sh --check-requirements`** - new flag that verifies Python
  interpreter (>= 3.6), stdlib modules, tool scripts, SQL query files, sqlplus,
  anthropic package (optional), and pandoc (optional). Prints OK/WARN/FAIL per item
  and exits non-zero if any required dependency is missing.

## [1.9.0] - 2026-08-13

### Added

- **`sql/23-blind-spot-pdb.sql`** - blind-spot report, PDB scope (`dba_*` views, current
  container). Cross-checks every database user against the entity assignment of all
  enabled Unified Audit policies and answers "who is audited and who is not". Evaluates
  all three Oracle assignment forms: `BY USER` (direct and `ALL USERS`),
  `BY USERS WITH GRANTED ROLES` (resolved transitively via `CONNECT BY NOCYCLE`,
  including roles granted to `PUBLIC`) and `EXCEPT`. Result column `coverage_status`:
  `COVERED_DIRECT`, `COVERED_VIA_ROLE`, `COVERED_ALL_USERS`, `EXCLUDED_EXCEPT`,
  `BLIND_SPOT`. A user covered through a role is not reported as a blind spot; a user in
  an `EXCEPT` clause is reported as a deliberate exemption, not as a gap.
- **`sql/24-blind-spot-cdb.sql`** - same coverage model, CDB scope, all open containers
  in one pass with `con_id` / `pdb_name` as leading columns. Oracle provides no
  `CDB_AUDIT_UNIFIED_POLICIES` / `CDB_AUDIT_UNIFIED_ENABLED_POLICIES` - the Unified Audit
  catalog views exist without a `DBA_`/`CDB_` prefix and are always container-local. The
  CDB-wide view is therefore built with the `CONTAINERS()` clause, joined back to
  `CDB_USERS` / `CDB_ROLE_PRIVS` / `CDB_PDBS` on `CON_ID`.
  The two queries are deliberately kept separate rather than unified: different base
  information, and the CDB variant becomes unreadable on a database with many PDBs.
- **`sql/standalone/blind-spot-pdb.sql`** and **`sql/standalone/blind-spot-cdb.sql`** -
  standalone copy-paste versions for SQL\*Plus and SQL Developer. No tool setup, no
  substitution variables, no spool file; readable column formatting instead of CSV markup.
- **`sql/standalone/README.md`** - how to run the standalone queries and required privileges.
- **Report section 7.4 "Blind Spot Report"** (`tools/audit_report.py`): summary counts per
  `coverage_status`, detail table of `BLIND_SPOT` rows, and a separately labelled
  `EXCLUDED_EXCEPT` table. Prefers `24_blind_spot_cdb.csv`, falls back to
  `23_blind_spot_pdb.csv`. New `metric.blind_spots` row in the summary metrics table.
  All strings added in DE and EN.
- **Blind-spot quick start in `README.md`** with the `coverage_status` reference table
  and the PDB-vs-CDB rationale.

### Changed

- **`tools/anonymize_bundle.py`**: new `PDB` pseudonym category in `CATEGORY_ORDER`, so
  container names in the CDB-scoped output are pseudonymised (`PDB_001`) instead of
  triggering an `unknown schema type` warning and leaking through unchanged.
- **`tools/anonymize_audit_log.py`**: whitelist `CDB$ROOT`, `PDB$SEED` and `CON_*` in the
  new `PDB` category - these carry no customer information and are required to read a
  CDB-scoped report.
- **`bin/ora-db-audit.sh`**: queries 23 and 24 wired into the `QUERIES` array (25 queries).

### Notes

- Non-CDB caveat: `CONTAINERS()` requires a CDB. Query 24 was verified from `CDB$ROOT`
  (all containers) and from within a PDB (degrades cleanly to that one container). It was
  **not** verified against a true Non-CDB - use query 23 there. Query 24 captures the
  `V$DATABASE.CDB` flag into a `# cdb:` comment line so the CSV is self-documenting.
- `CONTAINERS()` returns OPEN containers only. A PDB in `MOUNTED` state is silently
  absent - cross-check `CDB_PDBS` / `V$PDBS` before declaring a PDB clean.

## [1.8.1] - 2026-07-08

### Fixed

- **DDL double-coverage note removed** (`tools/audit_report.py`): The
  `_detect_v2_ddl_double_coverage()` function and its Section 4.1 note were based on
  an outdated V2 assumption where `ODB_LOC_APP_OFFPATH_V2` included DDL actions.
  Since V2.1 OFFPATH is DML-only (INSERT/UPDATE/DELETE/MERGE); DDL_ALL covers schema
  changes for ALL USERS with no overlap. The misleading double-counting warning is removed.
- **`docs/v2-policy-architecture.md`**: Corrected OFFPATH scope (DML-only, no DDL
  overlap), added `ODB_LOC_ACC_MGMT_V2` (new V2.1 policy for GRANT/REVOKE/USER+ROLE
  management), expanded WHEN-clause description to include ISDBA exclusion, added
  schema-owner EXCEPT USER section, updated context attribute table with `Used by` column.

### Added

- **FP-005 (ISDBA_SESSION_EXCLUDED)** in AI prompts (DE + EN): SYSDBA sessions
  (`ISDBA = TRUE`) are excluded from `ODB_LOC_APP_OFFPATH_V2` via WHEN clause - SYS
  DML appears in PRIV_DBA_ALL_V2 records, not in off-path signals.
- **`offpath.isdba_exclusion_note`** message (DE + EN) in Section 7.2 when OFFPATH
  policy is active: explains that absent SYS DML in off-path records is expected.

## [1.8.0] - 2026-07-08

### Added

- **`sql/22-crit-pkg-executions.sql`** - new query for CIS 5.1.3 critical SYS package
  execution events (19 packages: DBMS_AW, DBMS_CRYPTO, DBMS_FGA, DBMS_JAVA_TEST,
  DBMS_JOB, DBMS_LOGMNR, DBMS_NETWORK_ACL_ADMIN, DBMS_OBFUSCATION_TOOLKIT,
  DBMS_REDACT, DBMS_REDEFINITION, DBMS_RLS, DBMS_SCHEDULER, DBMS_SQL_TRANSLATOR,
  DBMS_SYS_SQL, DBMS_TSDP_MANAGE, DBMS_TSDP_PROTECT, DBMS_XMLGEN, DBMS_XMLSTORE,
  OWA_UTIL). Aggregated by package x user x host.
- **Section 6.2 - Critical Package Executions** in report - new subsection listing
  CIS 5.1.3 package activity with policy-presence check. Source: `22_crit_pkg_executions.csv`.
- **Section 6.3 - Developer BY-USER Policies** in report - new subsection listing
  developer-scoped `BY USER` audit bindings with a scope hint.
- **`docs/v2-policy-architecture.md`** - cross-reference for the `ODB_LOC_*_V2`
  policy set: three-pillar architecture, context attributes, DDL double-coverage
  explanation, object-level EXECUTE note, role-based targets, 26ai DDL actions,
  and which report sections are affected.

### Changed

- **`sql/17-cis-coverage.sql`** (1.4.0) - CIS 5.3 check now covers both
  `STANDARD ACTION` and `OBJECT ACTION` EXECUTE (fixes false FAIL with V2
  `ODB_LOC_CRIT_PKG_V2` which audits at object level). CIS 5.5 FULL verdict
  now accepts explicit representative DDL+DML actions (CREATE TABLE, DROP TABLE,
  TRUNCATE TABLE, GRANT, REVOKE, INSERT, UPDATE, DELETE, MERGE) in addition to
  `ALL` - fixes false PARTIAL verdict when SYS/SYSTEM are audited by an
  explicit action list rather than `ACTIONS ALL`.
- **`sql/14-privileged-activity.sql`** - WHERE clause extended to include role
  holders via dynamic subquery on `AUDIT_UNIFIED_ENABLED_POLICIES` joined with
  `DBA_ROLE_PRIVS`. Covers `BY GRANTED ROLE` V2 targets (e.g. C##ODB_ROLE_DBA
  holders) without a static user list.
- **`tools/audit_report.py`** - Section 6 refactored into three subsections (6.1
  privileged users, 6.2 critical packages, 6.3 developer BY-USER). ADHOC policy
  detection added to section 3. DDL double-coverage note in section 4-7 volume
  block. Off-path V2 cross-reference note in section 7.2. 26ai DDL actions note
  after CIS coverage table. AI prompts updated to reference IS_KNOWN_CLIENT
  alongside IS_APP_ACCESS for FP-003 patterns.
- **`tools/audit_report_messages.py`** - new message keys for all V2-related
  additions: `policy.adhoc_warn`, `vol.ddl_double_coverage_note`,
  `cis.26ai_ddl_note`, `offpath.v2_crossref_note`, `section.06_1_priv`,
  `section.06_2_crit_pkg`, `section.06_3_dev`, `section.06_2_intro`,
  `section.06_3_intro`, `pkg.no_events`, `pkg.policy_missing_note`,
  `dev.policies_found`, `dev.hint`, `dev.none_found`. Section 6 and 6.1 intro
  strings updated to reference V2 role-based targets.
- **`bin/ora-db-audit.sh`** - added `22-crit-pkg-executions.sql` to QUERIES array.

## [1.7.3] - 2026-07-02

### Documentation

- Add expected runtime hint for `--ai` flag in `bin/ora-db-audit.sh` usage text
  (~2-3 min via Anthropic API, ~6 min via `claude` CLI)
- Add runtime note to `docs/usage.md` UC-7 (AI Findings)

## [1.7.2] - 2026-05-29

### Fixed

- Fix markdownlint MD022/MD009/MD012 errors in CHANGELOG.md introduced in v1.7.1

## [1.7.1] - 2026-05-29

### Added

- Placeholder release entry (no functional changes)

## [1.7.0] - 2026-05-29

### Added

- **Section 7.3 - Uncovered Users** (`render_section_07_3_uncovered`) - new report
  section listing all open non-Oracle user accounts and roles that are not covered
  by any enabled non-logon audit policy. Coverage tiers: P1 (BY USER direct),
  P2 (BY GRANTED ROLE, depth=1), ALL USERS (blanket policy, result is empty).
  Source: `21_uncovered_users.csv`.
- **`sql/21-uncovered-users.sql`** - new bundle query using CTEs `non_logon_policies`,
  `all_users_flag`, `direct_covered`, `role_covered`, `all_principals`. Result set is
  empty when an ALL USERS policy is active. Outputs `principal`, `principal_type`
  (USER/ROLE), `covered_direct`, `covered_via_role`, `covered_all_users`.
- **Section 11 - Policy DDL** (`render_section_11_policy_ddl`) - new report section
  rendering DBMS_METADATA.GET_DDL output for each custom audit policy. Oracle-supplied
  policies (`ORA$`, `ORA_`, `UNIFIED_AUDIT_` prefixes) are excluded. Source:
  `16_policy_ddl.csv`.
- **Executive summary AI placeholder** - `<!-- AI_STATUS_PENDING -->` sentinel in
  the metrics table is replaced with the actual AI finding count when `--ai` runs,
  giving readers a meaningful summary before opening the AI section.
- **Progress output per SQL query** in `bin/ora-db-audit.sh` - each of the 23 queries
  now prints `[N/M] filename ... done (Xs)` or `FAIL` to stdout. Each query runs in an
  independent sqlplus session (re-runs `00-setup.sql` for DEFINEs). All sessions log
  to `_sqlplus.log`.
- **Section 7.2.1 context event list** (F1) - after the context-policy table, a second
  table lists the actual `policy / user / action / events / RC` rows for all events
  fired by context-conditioned policies (excluding LOGON/LOGOFF). Source:
  `05_policy_user_action.csv`.
- **User list column in Section 7.2.2** (F2) - off-path host table now includes a
  `Users` column listing up to 5 distinct DB users per host (then `+N more`). Derived
  from `11_host_user_program.csv`, no SQL change required.
- **Language-aware AI section header** (F3) - Section 11 (AI-Findings) heading and
  generated/disclaimer lines are now rendered via `t()` using the active `--lang`,
  eliminating hardcoded German text.
- **`--fp-patterns FILE`** entries `19-offpath-candidates.sql`, `20-fp-role-grantees.sql`,
  `21-uncovered-users.sql` added to `QUERIES` array in `bin/ora-db-audit.sh`.
- **New message keys** in `audit_report_messages.py` (DE + EN): `offpath.ctx_events_header`,
  `offpath.ctx_events_none`, `label.user`, `label.action`, `label.return_code_short`,
  `label.users`, `ai.section_title`, `ai.generated_line`, `ai.disclaimer`,
  `ai.standalone_title`, `ai.standalone_generated`, `ai.standalone_model`,
  `ai.standalone_dbsid`, `ai.footer`, `ai.fp_section_note`, `metric.ai_findings`,
  `metric.ai_pending`, `metric.ai_done`, `section.07_3_uncovered`,
  `metric.uncovered_users`, `uncovered.all_users_note`, `uncovered.none`,
  `uncovered.found`, `uncovered.intro`, `uncovered.depth_note`, `uncovered.source`,
  `uncovered.csv_missing`, `label.principal`, `label.principal_type`,
  `label.covered_direct`, `label.covered_role`, `section.11_policy_ddl`,
  `policy_ddl.section_intro`, `policy_ddl.none`, `policy_ddl.source`.

### Changed

- **`tools/audit_report.py` `TOOL_VERSION`** bumped `1.4.0` → `1.5.0`.
- **`QUERY_FILES`** extended with entries `"19": "19_offpath_candidates"` and
  `"21": "21_uncovered_users"`.
- **`render_section_07_security_signals`** now calls `render_section_07_3_uncovered`
  at the end (both the normal and early-return paths render Section 7.3).
- **`render_report`** now calls `render_section_11_policy_ddl` after Section 10.
- **`render_executive_summary`** extended with two new metric rows: uncovered user
  count (from `21_uncovered_users.csv`) and AI findings (sentinel / actual count).
- **`_run_ai_analysis`** uses language-aware strings for the AI section header,
  generated line, and disclaimer; replaces the `_AI_STATUS_SENTINEL` in the
  already-written report with the actual finding count before appending the AI section.
- **`tools/audit_report_messages.py` version** bumped `1.2.0` → `1.3.0`.
- **`bin/ora-db-audit.sh`** QUERIES array now has 23 entries (was 20).

## [1.6.0] - 2026-05-29

### Added

- **False Positive Detection Framework** - programmatic pre-AI screening for
  structural Oracle Unified Audit engine behaviors that produce spurious events.
  Four detection patterns (FP-001 to FP-004) identify false positive candidates
  before the AI call and inject context into the AI prompt; results are also
  appended as a separate Section 12 in the report.
- **`sql/20-fp-role-grantees.sql`** - new bundle query that cross-references
  `BY GRANTED ROLE` audit policy bindings with actual `DBA_ROLE_PRIVS` grants.
  Allows FP-001 detection to confirm whether audit-trail users actually hold
  the audited role. LEFT JOIN so policies with no grantees (empty role) appear
  with `grantee = NONE`. Output file: `20_fp_role_grantees.csv`.
- **`tools/fp_patterns.json`** - machine-readable false positive pattern
  definitions. Each pattern has `id`, `detection_type`, `oracle_behavior`,
  `policy_requirement`, `verify_sql`, and `remediation`. Custom patterns can
  be added via `--fp-patterns custom.json`.
- **`docs/false-positive-patterns.md`** - full documentation of Oracle engine
  behaviors that cause false positives (FP-001 to FP-004), policy requirements
  and assumptions (A1-A4), detection logic, fix guidance, and extension framework.
- **`--fp-patterns FILE`** CLI argument in `audit_report.py` - optional path to
  a custom FP pattern JSON file. Defaults to `tools/fp_patterns.json` next to
  the script.
- **FP detection engine in `audit_report.py`** (`load_fp_patterns`,
  `detect_false_positives`, `render_fp_context_for_ai`, `render_fp_section`) -
  four detection functions mapping to `detection_type` values in the pattern JSON:
  `role_binding_check` (FP-001), `when_condition_check` (FP-002),
  `context_null_check` (FP-003), `policy_enabled_check` (FP-004).
- **`{fp_context}` injection** in both AI user prompt templates (de/en) -
  FP candidates detected by the engine are rendered as a structured block
  prepended to the report text, instructing the AI to tag affected findings
  with `[FP-SUSPECT: FP-NNN]`.
- **`docs/ai-analysis-rules.md` §2.8** - "Oracle Engine Behaviors - Known False
  Positive Sources" rule contract for the AI: FP-001 to FP-004 behaviors,
  mandatory `[FP-SUSPECT]` tagging, and the verify-before-conclude rule for
  `BY GRANTED ROLE` findings. Version bumped 0.3.0 → 0.4.0.

### Changed

- **`tools/audit_report.py` `TOOL_VERSION`** bumped `1.3.2` → `1.4.0`.
- **`QUERY_FILES`** extended with entry `"20": "20_fp_role_grantees"`.
- **AI system prompts** (de/en) extended with Oracle engine behavior notes
  for FP-001, FP-002, FP-003, and cross-check instructions.
- **`_run_ai_analysis`** now accepts optional `bundle`, `policy_ddl_map`, and
  `fp_patterns` parameters to enable pre-AI FP detection.
- **`_write_export_prompt`** now accepts optional `fp_context` parameter so
  exported prompts include FP candidate context.

## [1.5.0] - 2026-05-28

### Added

- **Section 7.2.1 Application Context (Scenario A)** - new subsection in
  Security Signals automatically detects `SYS_CONTEXT(...)` conditions in audit
  policies (query 03) and lists the context name, attribute, and policy set.
  All records from context-conditioned policies are off-path by definition.
  NULL-fallback hint rendered when context is detected.
- **Section 7.2.2 Pattern-based Classification (Scenario B)** - existing
  off-path host table moved into dedicated subsection; always rendered.
- **Generic Kubernetes pod patterns** added to `DEFAULT_PATTERNS` and
  `DEFINE APP_PATTERN` in `sql/19-offpath-candidates.sql`:
  - `-[a-z0-9]{10}-[a-z0-9]{5}$` - K8s ReplicaSet/Deployment pod
  - `-[0-9]{10}-` - K8s CronJob pod (Unix timestamp embedded in name)
- **`_detect_audit_context(policy_fd)`** helper in `audit_report.py` scans
  policy conditions for non-USERENV `SYS_CONTEXT` references; returns list of
  `{ctx, attr, policies}` dicts.
- **`docs/configuration.md`** - extended Patterns File section with built-in
  defaults table, K8s pattern explanation, and Application Context integration note.

### Changed

- **`docs/use-cases/off-path-detection.md`** - full rewrite with two-scenario
  model: Scenario A (Application Context, context package configuration,
  NULL-fallback pattern, finding severity matrix) and Scenario B (pattern-based,
  default patterns, K8s coverage, triage heuristics, customer patterns JSON).
- **Section 7.2** heading retained as container; subsections 7.2.1 and 7.2.2
  added (H4 level); existing off-path table unchanged in structure.

## [1.4.3] - 2026-05-28

### Changed

- **`docs/ai-analysis-rules.md` §2.6 rewritten** - replaces single vague
  rule with two-scenario model: Scenario A (Application Context deployed,
  recognisable by `SYS_CONTEXT(...)` condition in audit policy) and
  Scenario B (pattern-based only, no context). Removes tool-specific names
  (`ODB_AUDIT_CTX_PKG`, `ODB_LOC_APP_OFFPATH_V1`, `C_APP_HOST_PATTERN`)
  since the context name is customer-specific. Version bumped 0.2.0 → 0.3.0.
- **Default app-host pattern extended** - `^app-` added to `DEFAULT_PATTERNS`
  in `tools/audit_report.py` and to `APP_PATTERN` DEFINE in
  `sql/19-offpath-candidates.sql`. Hosts named `app-*` (e.g. `app-classic`,
  `app-paas`) are now classified as APP instead of OFF-PATH by default.

## [1.4.2] - 2026-05-28

### Added

- **`--version` / `-V` flag for `ora-db-audit.sh`** - prints the SemVer string
  and exits. Version is read from the `VERSION` file at runtime; falls back to
  a hardcoded constant so the flag works from a dist tarball without the repo.
- **Version shown in `--help` banner** - first line of help output now includes
  the tool version so DBAs can confirm what they are running without a separate
  `--version` call.
- **Partition `high_value` column in Section 2 Trail Storage** - each
  `AUD$UNIFIED` partition now shows its upper boundary (e.g.
  `TIMESTAMP' 2026-05-30 00:00:00'`). Makes it immediately visible when old
  1-month partitions coexist with new 1-day partitions after a
  `DBMS_AUDIT_MGMT.SET_AUDIT_TRAIL_PROPERTY` interval change. Emitted via a
  PL/SQL cursor loop (avoids ORA-00997 on the LONG column in join context).

### Fixed

- **`bundle_version` / `tool_version` in `manifest.json` were hardcoded** - both
  fields now reflect the actual `SCRIPT_VERSION` (read from `VERSION` at startup)
  instead of the stale `1.3.6` constant.
- **`ora-db-audit.sh` header version was stale** - script `# Version` comment
  out of sync with `VERSION` file; now aligned to `1.4.2`.

## [1.4.1] - 2026-05-28

### Fixed

- **`02-storage.sql` wrong column name `audit_trail_type`** - column in
  `DBA_AUDIT_MGMT_CLEANUP_JOBS` and `DBA_AUDIT_MGMT_LAST_ARCH_TS` is `audit_trail`.
  The wrong name caused ORA-904, SQL*Plus fell back to defaults (`purge_job_count=0`,
  `last_archive_timestamp=(not set)`), triggering false F-01 HIGH findings.
- **`bin/ora-db-audit.sh` `--to-html` prefers pandoc** - `to_html()` now tries
  `pandoc` first (richer output, no Python dep); falls back to `md_to_html.py`
  only when pandoc is absent. Error message updated to list both install options.

### Added

- **Section 2 trail management table** - `render_section_02_storage` now renders
  purge job count, status, last archive timestamp, and partition interval from
  `02_storage.csv` metadata. Warnings emitted when purge job is missing or
  `LAST_ARCHIVE_TIMESTAMP` is unset.
- **Ghost events INFO note in Section 4** - after the policy volume table, policies
  with trail events but empty `enabled_option` (currently inactive) are listed with
  a clear INFO note. Prevents false redundancy findings from historical events.
- **`docs/ai-analysis-rules.md` sections 2.5-2.7** - rules for ghost events (2.5),
  off-path inference (2.6), and purge metadata reliability (2.7).

## [1.4.0] - 2026-05-28

### Added

- **Documentation overhaul** - new `docs/` structure with dedicated pages for
  installation, configuration, usage, troubleshooting, and best practices.
  Each source directory now has its own `README.md`.
- **`requirements.txt`** - explicit Python package requirements.
  `markdown>=3.0` required for `--to-html`; `anthropic` optional for `--ai`.
- **`templates/collection-quickref.md`** - condensed, printable one-page guide
  for customer DBAs: prerequisites, run command, and what to send.
- **`docs/README.md`** - documentation index with quick-navigation links.

### Fixed

- **`--to-html` fails with `ModuleNotFoundError: No module named 'markdown'`**
  (`bin/ora-db-audit.sh`) - added a pre-flight check in `to_html()`: if the
  `markdown` Python package is not installed, the script now exits with a clear
  error and install instructions instead of a raw Python traceback.

### Changed

- **`README.md`** - rewritten to be concise (~150 lines); detailed CLI
  reference, use cases, and output structure moved to `docs/`.
- **`docs/history/`** removed from repository (internal planning documents
  not relevant to public release); path added to `.gitignore`.

## [1.3.6] - 2026-05-28

### Fixed

- **`--include-appendix` missing from `bin/ora-db-audit.sh`**
  (`bin/ora-db-audit.sh`) - the flag existed in `tools/audit_report.py`
  but was never exposed in the shell entry point. Added `--include-appendix`
  flag: sets `INCLUDE_APPENDIX=1`, passes `--include-appendix` to
  `audit_report.py` via `render_report`. Help text describes when to use it.

## [1.3.5] - 2026-05-28

### Fixed

- **Misleading "Full list in Appendix" hint** (`tools/audit_report_messages.py`)
  - Section 3 showed "_Full list in Appendix (all policies)._" even when
    `--include-appendix` was not passed and therefore no appendix was rendered.
  - Message updated (DE + EN) to "_Full action list available with
    `--include-appendix`._" - accurately describes the flag required to
    generate the detail table.

## [1.3.4] - 2026-05-28

### Added

- **`--to-html` flag** (`bin/ora-db-audit.sh`) - converts `audit_report.md`
  to `audit_report.html` after report generation. Implies `--report`.
  Works in both live collection and `--from-bundle` mode. Uses
  `tools/md_to_html.py` with `docs/report.css` when available; falls back to
  the inline stylesheet automatically. Output is written as
  `audit_report.html` next to the source `.md` in the bundle directory.
- **`docs/` included in dist tarball** (`Makefile`) - `docs/*.css` (including
  `report.css`) is now copied into the distribution package alongside
  `docs/*.md`. The `--to-html` flag therefore works correctly in a deployed
  dist installation without a full repository checkout.

## [1.3.3] - 2026-05-28

### Added

- **`make to-html` target** (`Makefile`, `tools/md_to_html.py`,
  `docs/report.css`) - converts an existing `audit_report.md` to a
  standalone HTML file without re-running the full report pipeline or the
  AI analysis. Usage: `make to-html BUNDLE=<dir>` or
  `make to-html MD=<file.md>`. Output is written next to the source `.md`
  file.
  - Uses pandoc when available (`--standalone --embed-resources --toc
    --toc-depth=2`); warns and falls back to `tools/md_to_html.py` (Python
    `markdown` package) when pandoc is not installed.
  - `docs/report.css` - GitHub Markdown-inspired stylesheet (Inter/system
    font stack, bordered tables with alternating rows, TOC box, code
    blocks, blockquote style, red bold for FAIL/PARTIAL verdict markers).
    Embedded into the HTML by pandoc (`--embed-resources`) so the file is
    fully self-contained. The Python fallback uses the same file when
    available, with a compact inline stylesheet as a last resort.
  - `make to-html` without arguments prints usage with examples.
  - New "Report" section in `make help`.

## [1.3.2] - 2026-05-28

### Fixed

- **CIS Section 9 empty** (`sql/17-cis-coverage.sql`) - `ORA-00904` on
  `P.ENTITY_TYPE`: `entity_name` and `entity_type` are columns of
  `AUDIT_UNIFIED_ENABLED_POLICIES` (alias `e`), not `AUDIT_UNIFIED_POLICIES`
  (alias `p`). Fixed by changing `p.entity_name` / `p.entity_type` to
  `e.entity_name` / `e.entity_type` in the `active_policies` CTE.

### Changed

- **Section 3 Policy Inventory restructured** (`tools/audit_report.py`):
  - Header count now shows unique policy names (was raw action-row count -
    e.g. "3383" instead of the correct number of distinct policies).
  - New overview table: one row per unique `(policy_name, entity, type,
    enabled_option)` - mirrors `aud_policies_show_aud.sql` format. Custom
    policies listed before Oracle-supplied; `audit_condition` shown once
    per policy (truncated to 60 chars).
  - Full action-level detail moved to appendix subsection (`--include-appendix`
    flag); no row cap - never truncated regardless of `--top-n`.
  - Executive summary "Active Audit Policies" metric also fixed to show
    unique policy count.

- **Section 9 CIS Coverage - detail subsection added**
  (`tools/audit_report.py`): after the 5-row summary table a new subsection
  lists every policy that covers at least one CIS 5.1-5.5 requirement,
  cross-referenced from `03_policy_inventory.csv`. Columns: CIS controls
  covered, policy name, ORA flag, enabled option, entity, type, S/F flags.
  Never truncated.

## [1.3.1] - 2026-05-28

### Fixed

- **`--export-prompt` language** - the exported AI prompt file now uses the
  same language as the report (`--lang de` -> German prompts,
  `--lang en` -> English prompts). Previously the prompt was always German
  regardless of `--lang`. Both the system prompt and the user task prompt
  are now language-keyed (`AI_SYSTEM_PROMPTS`, `AI_USER_PROMPT_TEMPLATES`
  dicts); the live AI analysis path (`--ai`) inherits the same fix.

## [1.3.0] - 2026-05-28

### Added

- **ORA$MANDATORY metric** - executive summary Kennzahlen now shows the
  `ORA$MANDATORY` event count as a dedicated row in the metrics table
  (source: `04_policy_volume.csv`).
- **CIS action-based coverage** (`sql/17-cis-coverage.sql`,
  `tools/audit_report.py`) - Section 9 now compares the actual audit actions
  of enabled policies against CIS 5.1-5.5 requirements instead of checking
  for hard-coded policy names (`CIS_CDB_*`). New output columns:
  `custom_policies` (covering custom policies, drives the verdict) and
  `oracle_policies` (Oracle-supplied policies, informational only). Verdicts:
  PASS (full unconditional coverage by a custom policy), PARTIAL (only
  conditional or user-scoped coverage), FAIL (no custom policy covers it).
- **`--export-prompt` optional FILE** - the FILE argument to `--export-prompt`
  is now optional. Without it, the prompt is written to
  `<bundle_dir>/<bundle_name>_prompt.txt` automatically.

### Fixed

- **top-n display default** - `tools/audit_report.py` now defaults the table
  row cap to the bundle manifest's `top_n` value (set during collection) rather
  than a hard-coded 20. Pass `--top-n N` to override explicitly; `--top-n 0`
  removes the cap entirely (show all rows).
- **UNIFIED AUDIT TRAIL FILES not legacy** - `sql/01-config.sql` now correctly
  marks `UNIFIED AUDIT TRAIL FILES` entries as `legacy_param=0` (not legacy).
  Previously they were labelled `_(legacy)_` in Section 1 despite being part
  of the Unified Audit infrastructure.
- **`--export-prompt` unbound variable** - running `--export-prompt` without
  a file argument no longer causes an `unbound variable` crash (`$2` guard
  added). The flag now accepts an optional filename.

### Changed

- `sql/17-cis-coverage.sql` CSV schema changed: old 9-column format
  (`policy_name`, `policy_exists`, `policy_enabled`, `except_user_count`, ...)
  replaced by 5-column action-coverage format
  (`cis_control`, `cis_title`, `verdict`, `custom_policies`, `oracle_policies`).
  Bundles generated with earlier versions render with a legacy fallback path.
- `tools/audit_report.py` version `1.2.0` -> `1.3.0`.
- `bin/ora-db-audit.sh` version `1.2.4` -> `1.3.0`.

## [1.2.4] - 2026-05-28

### Fixed

- **B10** - `bin/ora-db-audit.sh`: when `--from-bundle` is used without an
  explicit `--lang` flag, the report language is now auto-detected from the
  `"lang"` field in the bundle's `manifest.json`. Previously, reprocessing a
  bundle always defaulted to `de` regardless of the language used during
  collection, so `--report --ai --from-bundle <bundle>` would produce a German
  report even when the original run used `--lang en`. An explicit `--lang`
  still takes precedence over the manifest value.

### Changed

- `write_manifest()` now records the active report language as `"lang"` in
  `manifest.json` so future `--from-bundle` runs can restore it automatically.
- `bin/ora-db-audit.sh` version `1.2.3` -> `1.2.4`.

## [1.2.3] - 2026-05-28

### Fixed

- **B9** - `bin/ora-db-audit.sh`: bundle directory and tarball name now
  includes the PDB name when `--pdb` is set. Previously the name was
  `ora-db-audit_<DBSID>_<TS>` regardless of PDB, making it impossible to
  distinguish bundles from different PDBs in the same CDB collected on the
  same host. New pattern: `ora-db-audit_<DBSID>[_<PDB>]_<TS>` (PDB
  lowercased for consistency with DBSID). The `manifest.json` now includes a
  `"pdb"` field, and the bundle `README.md` shows the PDB row.

## [1.2.2] - 2026-05-28

### Fixed

- **B8** - `bin/ora-db-audit.sh`: `--lang`, `--export-prompt`, and
  `--customer-prefix` were not forwarded to `tools/audit_report.py` when
  `--report` was used. `--lang en` caused `ERROR: unknown option: --lang`
  because the flag was consumed by the shell script's `parse_args()` and then
  silently dropped. Fixed by passing all three to `render_report()` via
  `report_args`. `--customer-prefix` was already wired to `anonymize_bundle.py`
  but not to `audit_report.py` (where it controls the AI prompt context).

### Changed

- `bin/ora-db-audit.sh` version `1.2.0` -> `1.2.2`.
- README: document `--lang` and `--export-prompt` in the command reference.

## [1.2.1] - 2026-05-28

### Added

- `Makefile` dist target now includes `docs/` and `docs/use-cases/` in the
  release tarball so the documentation is available to users who deploy from
  a tarball without a git clone. Also includes `CHANGELOG.md` in the dist.
- `DOCS_DIR := docs` variable added to Makefile for consistency.
- `dist-verify` now checks `tools/export_siem.py`, `README.md`, and
  `CHANGELOG.md` as required tarball entries.

### Changed

- README.md: comprehensive documentation covering usage, purpose, all flags,
  multitenant CDB/PDB handling, user privilege requirements for non-SYSDBA
  login, six use cases (local collect, anonymise+share, full on-host, remote
  report, large trails with --sample-rows, SIEM export), patterns file,
  report sections, SIEM export section, updated SQL query table.

## [1.2.0] - 2026-05-28

### Added

- **R3** - `--sample-rows N` flag in `bin/ora-db-audit.sh`: limits the source
  rows fed into the heavy profiling queries (08-12, 15) via `ROWNUM <= N`
  in the WHERE clause. Default `0` (no limit). Export `ORADBA_SAMPLE_ROWS`
  injected via `sql/00-setup.sql` into `DEFINE SAMPLE_WHERE` and
  `DEFINE sampled`. Each affected query emits `# sampled: true/false` in
  its CSV preamble. The executive summary notes the sampling blind spot when
  `manifest.json` reports `sample_rows > 0`.
- **D2** - `tools/export_siem.py`: reads an anonymised (or raw) bundle and
  writes OCSF 1.3 Database Activity JSON Lines (`--format ocsf`) or a
  Microsoft Sentinel / Log Analytics CSV (`--format sentinel`). Default
  sources: queries 08, 11, 13, 14, 19 (off-path candidates if present).
  Wired into `bin/ora-db-audit.sh` via `--export-siem FORMAT OUTPUT`.
- `sql/00-setup.sql`: sampling DEFINE injection block (single-line HOST
  conditional for `SAMPLE_WHERE` and `sampled` SQL*Plus DEFINEs).

### Fixed

- **B6** - `bin/ora-db-audit.sh` sanity check used `${q%.sql}.csv`
  (hyphenated, e.g. `01-config.csv`) but SQL SPOOL commands produce
  underscored filenames (`01_config.csv`). Fixed by normalising
  `${stem//-/_}` before the existence check. All 18 outputs were
  previously reported as missing even when they existed.
- **B7** - `tools/anonymize_bundle.py`: `TABLESPACE_STATE` schema hint
  (used by `sql/02-storage.sql` for tablespace_name) was not in
  `VALID_KEEP_TYPES`, causing a spurious `WARN: unknown schema type`
  on every anonymisation run. Added to `VALID_KEEP_TYPES`.
- **UX1** - `bin/ora-db-audit.sh` invoked without arguments now displays
  `--help` instead of attempting a `/ as sysdba` collection against the
  CDB$ROOT. On 21c+ multitenant databases (the default), a no-arg run
  almost never yields useful results.

### Changed

- File-level version numbers (`# Version:` headers, `TOOL_VERSION`
  constants, `bundle_version` / `tool_version` in `manifest.json`) now
  align with the repo SemVer (`VERSION` file). Previously internal tool
  files used a separate `0.x.x` numbering, causing confusion when the
  manifest reported `tool_version: 0.x.x` against a `1.x.x` release.
- `bin/ora-db-audit.sh` version bumped to `1.2.0`.
- `tools/audit_report.py` `TOOL_VERSION` bumped to `1.2.0`.
- `tools/audit_report_messages.py` version bumped to `1.2.0`.
- `tools/anonymize_bundle.py` `VALID_KEEP_TYPES` extended with
  `TABLESPACE_STATE`.

## [1.1.1] - 2026-05-28

### Added

- **R5** - Dual-language output (`--lang en|de`, default `de`) in
  `tools/audit_report.py`. `MESSAGES["en"]` populated in
  `tools/audit_report_messages.py` with full English translations of all
  user-facing strings: section titles, table column headers, verdict messages,
  audit-mode blockquotes, storage verdicts, CIS and audit-roles notes, tuning
  rationale strings. `SUPPORTED_LANGUAGES` extended to `("de", "en")`.
  `validate_catalog("en")` returns empty (no drift).
- **D1** - Off-path detection use case (`docs/use-cases/off-path-detection.md`):
  covers pattern-based vs. application-context-based detection, configuration
  options, triage heuristic, and comparison table.
- **D1** - `sql/19-offpath-candidates.sql`: surfaces host + user combinations
  not matching `APP_PATTERN` / `INFRA_PATTERN` / `DBA_PATTERN`. No
  `ODB_AUDIT_CTX` deployment required. Output schema compatible with
  `anonymize_bundle.py` (PSEUDO:HOST, PSEUDO:DBUSER, COUNT anonymisation).
- 2 new pytest tests for EN catalog completeness and EN report content
  (38 total, all passing).

### Changed

- `tools/audit_report_messages.py` version `0.2.0` -> `0.3.0`.

## [1.1.0] - 2026-05-28

### Added

- **R1** - `render_section_09_cis_coverage()` in `tools/audit_report.py`: new
  Section 9 emits a per-control PASS/**WARN**/**FAIL** table for CIS Benchmark
  controls 5.1-5.5. Reads `17_cis_coverage.csv` from the bundle; falls back
  gracefully when the file is absent (older bundles).
- **R2** - `render_section_10_audit_roles()` in `tools/audit_report.py`: new
  Section 10 lists `AUDIT_ADMIN` / `AUDIT_VIEWER` grantees with their
  risk flags (**WARN** / **REVIEW** rows highlighted). Reads
  `18_audit_roles.csv`; falls back gracefully when absent.
- **R4** - `--export-prompt FILE` flag in `tools/audit_report.py`: writes the
  full AI analysis prompt (report data embedded) to FILE instead of sending it
  to the Claude API. Output includes a provider-agnostic header with paste
  instructions for claude.ai, ChatGPT, Gemini, and API callers. Works without
  an API key or Claude CLI installed.
- 5 new pytest tests covering Section 9, Section 10, and `--export-prompt`
  (36 total, all passing).

### Changed

- AI-Findings section renumbered from `## 9.` to `## 11.` to make room for
  the new CIS and Audit-Roles sections (9 and 10).
- `TOOL_VERSION` bumped to `0.3.0`.

## [1.0.2] - 2026-05-28

### Fixed

- **B1** - `sql/01-config.sql`, `sql/02-storage.sql`, and ten further SQL
  files had `PROMPT # cis_controls: -` where the trailing `-` is the
  SQL\*Plus line-continuation character. The next PROMPT line was silently
  merged into the same output line, causing `# audit_mode:` and other
  metadata markers to vanish from the CSV preamble. Changed to
  `PROMPT # cis_controls:` (no trailing dash) in all 12 affected files.
- **B2** - `sql/02-storage.sql` Phase 3 SELECT consumed SQL files 03-06 as
  variable values. Two root causes: (a) `INTERVAL` is an Oracle reserved
  word and raised `ORA-00904` when used unquoted as a column name in
  `dba_part_tables`; (b) no `DEFINE` defaults existed for
  `PURGE_JOB_COUNT`, `PURGE_JOB_STATUS`, `LAST_ARCH_TS`, `PART_INTERVAL`,
  so a failing SELECT left them undefined and SQL\*Plus prompted interactively,
  reading the next `@.../03-*.sql` paths as values. Fixed by adding four
  `DEFINE` defaults before the SELECT and quoting `"INTERVAL"`.
- **B3** - `sql/16-policy-ddl.sql` raised `ORA-22848: cannot use DISTINCT
  with LOB columns` because `SELECT DISTINCT` with a `DBMS_METADATA.GET_DDL`
  CLOB column forces a CLOB-equality comparison. Fixed by deduplicating
  `policy_name` in a subquery first and then calling `GET_DDL` once per
  unique policy.
- **B4** - `sql/01-config.sql` emitted `legacy_param=0` for
  `dba_audit_mgmt_config_params` rows whose `audit_trail` is
  `OS AUDIT TRAIL`, `XML AUDIT TRAIL`, `STANDARD AUDIT TRAIL`, or
  `FGA AUDIT TRAIL`. Those rows belong to Traditional Auditing and must be
  suppressed in Pure-Mode reports. Fixed with a `CASE UPPER(audit_trail)
  WHEN 'UNIFIED AUDIT TRAIL' THEN 0 ... ELSE 1 END` expression. `ORDER BY`
  changed from `1, 2` (source, name) to `1, 4, 2` (source, trail, name)
  so Unified and non-Unified rows for the same parameter are grouped.
- **B5** - `tools/anonymize_bundle.py` pseudonymised every value in
  `PSEUDO:OBJECT` columns regardless of owner, turning Oracle-supplied
  objects such as `SYS.DUAL`, `AUDSYS` packages, and dictionary views into
  `OBJECT_NNN`. Added `ORACLE_SYSTEM_SCHEMAS` constant (union of
  `ORACLE_USERS` plus additional Oracle-supplied schemas) and made
  `anonymise_row` context-aware: when the companion `object_schema` / `owner`
  column in the same row resolves to a system schema, the object name is
  kept verbatim.

## [1.0.1] - 2026-05-28

### Added

- `ora-db-audit` root wrapper (no `.sh` extension) in the dist tarball -
  thin delegating script (`exec .../bin/ora-db-audit.sh "$@"`) so both
  `./ora-db-audit` and `./bin/ora-db-audit.sh` work after extracting the
  tarball. No extension distinguishes the user-facing command from the
  implementation script in `bin/`.

### Changed

- `Makefile` dist layout: `bin/ora-db-audit.sh` placed in a `bin/`
  subdirectory (matching the repo-clone layout) instead of the tarball
  root. Root convenience wrapper renamed `ora-db-audit` (no extension)
  to distinguish user-facing command from implementation script.
  `dist_manifest.json` entrypoint updated to `bin/ora-db-audit.sh`.
- `README.md` Quick Start: documents Option A (clone) and Option B (tarball)
  install paths; clarifies `./bin/ora-db-audit.sh` as the canonical entry
  point in both environments with the root wrapper as a convenience alias.

### Fixed

- `bin/ora-db-audit.sh` `--from-bundle` without explicit `--output` now
  defaults `OUTPUT_DIR` to the directory that contains the bundle file
  instead of `${PWD}/audit_bundle`. The report and extracted directory
  land next to the bundle, matching the v0.5.0 behaviour. Explicit
  `--output DIR` still overrides this default.
- `Makefile` dist / `bin/ora-db-audit.sh` - `REPO_ROOT` was computed as
  `parent(SCRIPT_DIR)` which resolves correctly only when the script lives
  in `bin/`. The v1.0.0 tarball placed the script at the install root,
  making `REPO_ROOT` point one directory too high and causing
  `ERROR: missing query file: .../sql/00-setup.sql` on every run. Fixed by
  keeping the `bin/` layout in the dist tarball so the path calculation is
  identical whether running from a clone or a tarball extract.
- `.github/workflows/ci.yml` - `sudo npm install -g bats` fixes EACCES
  permission error on Ubuntu runner (`/usr/local/share/man/man7`).
- `Makefile` `test-pytest` - pytest availability now checked at recipe
  execution time via `python -m pytest --version` instead of the
  parse-time `PYTEST` variable, which silently evaluated to empty when
  pytest is available as a module but not as a standalone binary in `PATH`.

## [1.0.0] - 2026-05-28

### Added

- `sql/00-setup.sql` through `sql/15-noise-candidates.sql` - 16 audit
  analysis SQL queries migrated from audit_pack-0.5.0, sanitised, with
  Apache 2.0 SPDX headers and hyphenated naming.
- `sql/16-policy-ddl.sql` - sources `DBMS_METADATA.GET_DDL('AUDIT_POLICY',
  policy_name)` per enabled policy. Replaces the F2 bug where Section 8.1
  generated wrong DDL from `UNIFIED_AUDIT_POLICIES` concat strings.
- `sql/17-cis-coverage.sql` (GAP-01) - CIS 5.1-5.5 policy presence and
  completeness check. Emits PASS/WARN/FAIL verdict per control based on
  policy existence, enabled status, SUCCESS/FAILURE flags, and EXCEPT USER
  exclusions.
- `sql/18-audit-roles.sql` (GAP-02) - AUDIT_ADMIN and AUDIT_VIEWER role
  membership check. Two-level role chain; classifies grantees as USER/ROLE
  with STANDARD/INFO/WARN/REVIEW risk flags.
- `bin/ora-db-audit.sh` - bash entry-point (was run_analysis_pack.sh),
  sanitised, OraDBA header, CUSTOMER_PREFIX default removed,
  shellcheck-clean.
- `tools/audit_report_messages.py` - centralised message dictionary
  enabling future dual-language output (DE default, EN ready in v1.1+).
  Lightweight dict-based design; rejects gettext infrastructure.
- `tools/audit_report.py` Phase D rewrite:
  - `_read_policy_ddl_csv` + `load_policy_ddl` + `extract_when_clause`
    helpers parse the multi-line CLOB output of `sql/16-policy-ddl.sql`
    via Oracle-identifier-pattern row detection (QUOTE OFF markup).
  - `when_clause_for(noise_row, headers, policy_ddl_map)` returns a
    structured dict grounded in actual policy DDL.
  - `render_section_08_tuning(file_data, top_n, policy_ddl_map)` emits
    DDL-context + condition-expression suggestions (NOT standalone
    ALTER statements - F2 fix).
  - `render_section_01_config` / `render_section_02_storage` apply the
    Pure-Mode decision matrices from ai-analysis-rules.md sections 5 + 6.
  - `--lang` CLI argument (de default; SUPPORTED_LANGUAGES is the i18n contract).
- `templates/customer-handover.md` - genericised customer handover
  template (no engagement-specific values).
- `docs/roadmap.md` - versioned roadmap v0.1 -> v1.0 with post-v1.0
  candidate features (v1.1 dual-language output, Off-Path Detection,
  v2.0 Policy Generator + Mixed-to-Pure migration helper).
- `docs/ai-analysis-rules.md` - Pure-Mode source of truth document
  defining which findings the AI report may raise, which Legacy
  artefacts to suppress, canonical UAP-concat split CTE, partition
  transient-state decision matrix, and Pure-vs-Mixed detection.
- `docs/compliance-mapping.md` - CIS Benchmark (19c v2.0.0, 23ai v1.1.0,
  26ai v1.0.0), DISA STIG 19c V1R5, and Oracle Unified Audit Best Practice
  Guidelines v2.0 compliance mapping. Includes SQL coverage matrix and gap
  analysis (GAP-01, GAP-02, GAP-03).
- `docs/use-cases/audit-analysis.md` + `docs/use-cases/audit-log-anonymisation.md` -
  sanitised use-case documentation.
- `tests/fixtures/sample_bundle/` - 18 anonymised CSV fixture files
  (Oracle 23ai Free, example.com hostnames, no NDA content), with
  v0.2.0 metadata format (`# audit_mode:`, `# cis_controls:`, trail health
  metadata). Fixture-level `.gitignore` excludes generated artefacts.
- `tests/bats/test-cli-parse.bats` - 10 bats tests for CLI flag parsing,
  validation, and error paths. sqlplus-gated tests use `require_sqlplus()`
  helper to skip cleanly without a live Oracle environment.
- `tests/bats/test-from-bundle.bats` - 5 bats tests for offline
  `--from-bundle` mode: extraction, dry-run, and Markdown report rendering.
  Bundle tarball is created on-demand from the fixture directory in setup().
- `tests/python/test_report_render.py` - 7 pytest tests verifying
  `audit_report.py` renders on the sample bundle without raising and produces
  expected output structure.
- `tests/python/test_anonymizer_roundtrip.py` - 5 pytest tests verifying
  `anonymize_bundle.py` produces a correct mapping.json, pseudonymises PSEUDO
  columns, and preserves whitelisted Oracle system accounts.
- `scripts/bump_version.sh` - SemVer bump script (patch/minor/major) with
  CHANGELOG stub creation.
- `.github/workflows/ci.yml` - GitHub Actions CI: markdownlint,
  shellcheck, bats, pytest (Python 3.10/3.11/3.12).

### Changed

- Repository layout: `src/` renamed to `bin/` for executable entry-point.
- `CLAUDE.md` repo layout reflects `bin/` instead of `src/`.
- `Makefile` - full rewrite following OraDBA Makefile standard: grouped
  sections (Lint, Test, Build/Distribution, Cleanup, Version Management,
  Release Management, Info), color output, proper tool detection at
  recipe evaluation time, `make dist` for deployable tarball,
  `make test-bats` and `make test-pytest` for test runners.
- `README.md` - rewritten for OSS audience: Quick Start, output structure,
  SQL query table with CIS mappings, compliance references, CI badge.
- `INITIAL_PROMPT.md` moved to `docs/history/initial-prompt-2026-05-27.md`.

### Fixed

- **F1** - AI prompt (`AI_USER_PROMPT_TEMPLATE` in `tools/audit_report.py`)
  no longer asks Claude to evaluate `audit_sys_operations` and
  `audit_trail Status` (Mixed-Mode-only parameters). The prompt now begins
  with an `audit_mode` check that short-circuits the analysis to a single
  Mixed-Mode-contamination finding when the database is not in Pure Mode.
- **F2** - `tools/audit_report.py` Section 8.1 no longer emits the
  Oracle-invalid `ALTER AUDIT POLICY <policy> CONDITION DROP` pattern.
  Suggestions are now boolean condition expressions grounded in actual
  `DBMS_METADATA.GET_DDL` output (from `sql/16-policy-ddl.sql`),
  accompanied by an explicit manual-apply instruction.
- **F3** - SQL queries 04, 05, 06, 07, 15 now apply the canonical UAP-concat
  split CTE (`REGEXP_SUBSTR` + `CONNECT BY LEVEL`) per
  `docs/ai-analysis-rules.md` Section 3. Previously these aggregated on
  the raw concatenated `UNIFIED_AUDIT_POLICIES` column, producing one
  row per concat-string instead of per individual policy.
- **F4** - `sql/02-storage.sql` exposes three distinct tablespace metadata
  values (default-for-new-partitions, current-partition, older-partitions)
  per `docs/ai-analysis-rules.md` Section 5. The reporter can now apply
  the D/C/O decision matrix and distinguish MISCONFIGURATION from TRANSIENT
  state after `ALTER TABLE MODIFY DEFAULT ATTRIBUTES TABLESPACE`.
- **F5** - `sql/01-config.sql` emits `# audit_mode:` metadata
  (`pure | pure-intent | pure-contaminated | mixed | unsupported`) per
  `docs/ai-analysis-rules.md` Section 6, and tags legacy parameters via a
  `legacy_param` schema-hint column so the reporter suppresses false-positive
  findings on them when mode is pure-ish.
- `bin/ora-db-audit.sh` - introduced `SQL_DIR=${REPO_ROOT}/sql` variable;
  replaced all `${SCRIPT_DIR}/${q}` references with `${SQL_DIR}/${q}`. The
  previous code looked for SQL files in `bin/` alongside the script, which
  was always wrong since SQL files live in `sql/`.
- `sql/02-storage.sql` (GAP-03, rev 0.3.0) - Phase 3 captures
  `purge_job_count`, `purge_job_status`, `last_archive_timestamp`, and
  `partition_interval` from `DBA_AUDIT_MGMT_CLEANUP_JOBS`,
  `DBA_AUDIT_MGMT_LAST_ARCH_TS`, and `DBA_PART_TABLES` into SQL*Plus
  DEFINEs. Four new `PROMPT #` metadata lines emitted in the CSV preamble.

## [0.1.0] - 2026-05-27

### Added

- Initial repository scaffolding
- Apache License 2.0
- Standard OraDBA repo layout (docs, src, scripts, sql, tools,
  templates, tests)
- CLAUDE.md with oracle-audit, bash-header, makefile skill references
- README, CONTRIBUTING, DISCLAIMER, SECURITY documentation stubs
- Slim Makefile (lint, version, changelog targets)
- INITIAL_PROMPT.md as briefing document for the follow-up
  development session

### Notes

This release is a **scaffolding marker** only. Content migration from
the internal audit_pack 0.5.0 tool (currently embedded in
`ora-db-audit-eng/artefacts/audit_pack-0.5.0/`) and v1.0.0 feature
development happen in a follow-up Claude Code session.
