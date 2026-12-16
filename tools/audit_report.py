#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# ------------------------------------------------------------------------------
# OraDBA - Oracle Database Infrastructure and Security, 5630 Muri, Switzerland
# ------------------------------------------------------------------------------
# Name.......: audit_report.py
# Author.....: Stefan Oehrli (oes) stefan.oehrli@oradba.ch
# Editor.....: Stefan Oehrli
# Date.......: 2026.05.29
# Version....: 1.7.0
# Purpose....: Read a (raw or anonymised) ora-db-audit bundle and render a
#              structured Markdown report for DBA, Security Engineer and
#              Auditor audiences. Generates an executive summary plus
#              per-query detail sections, host-pattern classification
#              (App / Infra / Off-Path) and tuning recommendations with
#              WHEN-clause templates for the noisiest policy-user-action
#              combinations.
# Notes......: Works on either the raw bundle (real customer values) or
#              the anonymised sibling bundle - the report does not change
#              its structure based on which one is fed in. Pattern config
#              defaults to a small built-in set; pass --patterns FILE.json
#              for customer-specific host classification patterns.
#              FP pattern config defaults to tools/fp_patterns.json; override
#              with --fp-patterns FILE.json for site-specific extensions.
#
# Usage......: audit_report.py BUNDLE_DIR [--output FILE]
#                              [--patterns FILE.json]
#                              [--fp-patterns FILE.json]
#                              [--include-appendix]
#                              [--top-n N]
#                              [--customer-prefix PREFIX]
#                              [--export-prompt FILE]
#                              [--dry-run] [--yes] [--verbose]
#
# License....: Apache License Version 2.0, January 2004 as shown
#              at http://www.apache.org/licenses/
# ------------------------------------------------------------------------------
# CHANGE LOG:
# 2026.05.29  oes  F1-F7: Section 7.3 uncovered users, Section 11 policy   1.7.0
#                  DDL, exec summary AI sentinel, per-query progress,
#                  ctx event list, off-path user list, language-aware AI
#                  header; QUERY_FILES 19+21; wire render_section_07_3 +
#                  render_section_11_policy_ddl into render pipeline.
# 2026.05.29  oes  False positive detection engine: QUERY_FILES entry 20,  1.4.0
#                  load_fp_patterns(), detect_false_positives(), render
#                  helpers, AI prompt hardening (Oracle behavior rules +
#                  fp_context injection), --fp-patterns CLI arg, Section 12.
# 2026.05.28  oes  R3: sampling note in exec summary; align version to     1.2.0
#                  repo SemVer (VERSION file = single source of truth).
# 2026.05.28  oes  R1+R2: CIS coverage (Section 9) and Audit-Roles        1.1.0
#                  (Section 10) report sections; R4: --export-prompt flag;
#                  AI section renumbered to 11.
# 2026.05.28  oes  Sanitised port from audit_pack-0.5.0 (renamed from     1.0.0
#                  audit_pack_report.py). DEFAULT_CUSTOMER_PREFIX cleared,
#                  ODB_AUDIT_CTX placeholder generalised.
# ------------------------------------------------------------------------------

import argparse
import csv
import io
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set, Tuple

# Re-use the bundle parser from the anonymiser - same '# schema:' format,
# identical preamble / CSV handling. Keeping both tools in sync avoids
# drift in how queries are interpreted.
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
from anonymize_bundle import (  # noqa: E402
    find_schema_line,
    parse_schema_line,
    split_preamble,
)
from audit_report_messages import (  # noqa: E402
    DEFAULT_LANGUAGE,
    SUPPORTED_LANGUAGES,
    t,
)


TOOL_VERSION = "1.7.0"
DEFAULT_TOP_N = None  # None = use bundle manifest top_n; 0 = unlimited
_AI_STATUS_SENTINEL = "<!-- AI_STATUS_PENDING -->"
DEFAULT_CUSTOMER_PREFIX = ""
DEFAULT_AI_MODEL = "claude-sonnet-4-6"
DEFAULT_AI_OP_PATH = ""
# Active language for user-facing strings. Set by parse_args(); the
# renderers read this module-level state via the t() helper.
# v1.0.0 ships German-only; v1.1+ adds EN via SUPPORTED_LANGUAGES.
LANG = DEFAULT_LANGUAGE

# AI prompts are language-keyed. Keys match SUPPORTED_LANGUAGES ("de", "en").
# Updating the rules doc (docs/ai-analysis-rules.md) and both prompt versions
# together keeps them in sync.
AI_SYSTEM_PROMPTS: Dict[str, str] = {
    "de": (
        "Du bist ein Oracle Security Architect mit Expertise in Oracle "
        "Unified Auditing (Pure Mode) auf 19c und 26ai. Analysiere "
        "Audit-Reports nach den unten verbindlichen Pure-Mode-Regeln. "
        "Strikte Trennung: Findings zu Traditional / Mixed-Mode-Artefakten "
        "sind ausdrücklich KEINE gültigen Findings - der Tool-Scope ist "
        "Pure Mode. Bewerte die im Report generierten Tuning-Vorschläge "
        "(Abschnitt 8.1) als Bedingungs-Ausdrücke, die manuell via "
        "DROP + CREATE AUDIT POLICY anzuwenden sind. "
        "Bekannte Oracle-Engine-Verhaltensweisen produzieren systematisch "
        "Artefakte im Audit Trail: BY GRANTED ROLE wird bei fehlgeschlagener "
        "Authentifizierung nicht ausgewertet; USERENV.IP_ADDRESS ist NULL "
        "für alle fehlgeschlagenen LOGONs (auch remote TCP); Custom-Context "
        "IS NULL Arme in WHEN-Bedingungen matchen alle failed LOGONs - "
        "dies gilt für beide V2-Context-Attribute IS_APP_ACCESS und "
        "IS_KNOWN_CLIENT gleichermassen (beide NULL bei failed LOGON). "
        "Diese Regeln IMMER prüfen bevor Event-Mengen als Security-Evidenz "
        "gewertet werden. Antworte auf Deutsch; "
        "Oracle-Objekt-Namen, SQL und Code-Blöcke bleiben Englisch."
    ),
    "en": (
        "You are an Oracle Security Architect with expertise in Oracle "
        "Unified Auditing (Pure Mode) on 19c and 26ai. Analyse audit "
        "reports according to the binding Pure-Mode rules below. Strict "
        "separation: findings about Traditional / Mixed-Mode artefacts are "
        "explicitly NOT valid findings - the tool scope is Pure Mode. "
        "Evaluate the tuning suggestions in the report (Section 8.1) as "
        "condition expressions to be applied manually via "
        "DROP + CREATE AUDIT POLICY. "
        "Known Oracle engine behaviors produce systematic audit trail "
        "artefacts: BY GRANTED ROLE is not evaluated for failed auth; "
        "USERENV.IP_ADDRESS is NULL for all failed LOGONs including remote "
        "TCP; custom-context IS NULL branches in WHEN conditions match all "
        "failed LOGONs - this applies equally to both V2 context attributes "
        "IS_APP_ACCESS and IS_KNOWN_CLIENT (both NULL on failed LOGON). "
        "Always apply these rules before interpreting event "
        "volumes as security evidence. "
        "Reply in English; Oracle object names, SQL, and code blocks stay "
        "in English."
    ),
}

AI_USER_PROMPT_TEMPLATES: Dict[str, str] = {
    "de": """\
Analysiere den folgenden Oracle Unified Audit-Report.

## Audit-Modus prüfen (zuerst!)

Im Report-Header steht `audit_mode: <wert>`. Vor jeder weiteren Analyse:

- `audit_mode = mixed` -> Tool-Scope überschritten. Gib EIN Finding aus:
  HIGH-Severity "Mixed-Mode-Kontamination", Empfehlung "Migration nach
  Pure Mode" (siehe `/oracle-audit` skill Mixed-to-Pure Section).
  KEINE weiteren Pure-Mode-Findings produzieren.
- `audit_mode = unsupported` -> EIN Finding: HIGH "Unified Auditing nicht
  aktiviert; Tool-Scope nicht anwendbar".
- `audit_mode in (pure, pure-intent, pure-contaminated)` -> normal weiter.

## Kontext

- Audit-Modus laut Report: siehe `audit_mode` Metadata oben
- Policy-Namensraum: {customer_prefix}_* (Custom), ORA_* nur als Referenz
- Hostnamen / Benutzernamen können anonymisiert sein (HOST_NNN, DBUSER_NNN, ...)
- Audit-Kontext-Variable (z.B. zur Off-Path-Klassifizierung): typisch
  `<CUSTOMER>_AUDIT_CTX` - falls nicht konfiguriert, fehlt Applikationskontext

## Regel-Kontrakt (Pure-Mode) - aus docs/ai-analysis-rules.md

### Out of scope (NICHT als Finding melden)

Findings, die folgende Legacy-Artefakte zitieren, sind ungültig und
müssen UNTERDRÜCKT werden:

- `audit_trail` Init-Parameter (Legacy; in Pure Mode ohne Effekt -
  auch der Wert `DB` ist KEIN Finding)
- `audit_sys_operations` (Legacy; in Pure Mode wird SYS per Policy auditiert)
- `audit_syslog_level` (Legacy)
- `audit_file_dest` als Audit-Trail-Konfiguration (Legacy)
- Traditional-AUDIT-Syntax in Empfehlungen (`AUDIT <stmt> BY ...`,
  `NOAUDIT <stmt>`); ausschliesslich Unified-Syntax verwenden
- Einzelne AUD$UNIFIED-Partitionen in SYSAUX wenn
  `audit_data_tablespace_default = AUDIT_DATA` (transient nach
  `ALTER TABLE MODIFY DEFAULT ATTRIBUTES TABLESPACE` - keine
  Misconfiguration)

### Gültige Findings (Pure Mode)

Diese Finding-Klassen sind erwünscht:

- DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL Job: konfiguriert?
- LAST_ARCHIVE_TIMESTAMP gesetzt vor Cleanup?
- AUD$UNIFIED Default-Tablespace ist SYSAUX (Misconfiguration)
- Policy-Coverage-Lücken (z.B. CIS-Pflicht-Bereiche ohne enabled policy)
- ORA_*-Policies (Oracle-supplied) aktiv obwohl Custom-Policies dieselben
  Events besser zugeschnitten abdecken
- Failed-Login-Muster (ORA-01017 Spitzen, Brute-Force-Verdacht,
  fehlkonfigurierter Job mit altem Passwort)
- Privilegierte Aktivität (SYS, SYSDBA, AUDIT_ADMIN, SYSBACKUP, ...)
- Off-Path-Hosts (nicht in App/Infra/DBA-Pattern klassifiziert)
- Mixed-Mode-Kontamination (AUD$ mit aktuellen Zeilen trotz Pure)
- Mandatory binary `*.aud` files: ungesteuertes Wachstum / keine Rotation

### Tuning-Vorschläge (Abschnitt 8.1)

Die im Report gelisteten WHEN-Klausel-Vorschläge sind Bedingungs-
Ausdrücke, ergänzt um eine fertige Anweisung. Manuell anzuwenden via:

```sql
ALTER AUDIT POLICY <name> CONDITION '(<bestehend>) AND (<vorschlag>)' EVALUATE PER <opt>;
```

(`WHEN` gibt es nur in `CREATE AUDIT POLICY`, nie in `ALTER`.)

Bewerte jeden Vorschlag:

- Compliance-Risiko: Darf laut Site-Policy supprimiert werden?
- Präzision: Kombination User+Programm ist enger als nur User - bevorzugen
- Falls KEIN Vorschlag sicher anwendbar: alternativen Ansatz begründen
  (Audit-Context, Whitelist, separate Suppression-Policy)

## Oracle-Engine-Verhalten: Bekannte False-Positive-Quellen

Diese Regeln beschreiben Oracle-Verhaltensweisen die systematisch Artefakte
in der Audit-Trail erzeugen. MUSS geprüft werden bevor Event-Mengen als
Security-Evidenz gewertet werden. Details: `docs/false-positive-patterns.md`.

**FP-001 (BY_GRANTED_ROLE_FAILED_LOGON):** Oracle wertet `BY GRANTED ROLE`
NICHT aus für unauthentifizierte Sessions. Jeder gescheiterte LOGON-Versuch
(ORA-01017, ORA-01045) erscheint unter einer BY GRANTED ROLE Policy unabhängig
davon ob der User die Rolle tatsächlich hat. Regel: Wenn ALLE Events eines
Users unter einer BY GRANTED ROLE Policy fehlgeschlagene LOGONs sind,
Rollenmitgliedschaft via `dba_role_privs` verifizieren bevor Schlussfolgerungen
gezogen werden. Tag: `[FP-SUSPECT: FP-001]`.

**FP-002 (IP_ADDRESS_NULL_FAILED_LOGON):** `USERENV.IP_ADDRESS` ist NULL für
ALLE fehlgeschlagenen Auth-Events, auch remote TCP. Eine WHEN-Bedingung mit
`IP_ADDRESS IS NULL` feuert daher auch für jeden fehlgeschlagenen Remote-LOGON.
Hohe Event-Zahlen unter einer solchen Policy bedeuten NICHT zwingend direkten
Datenbankzugriff (Bequeath). Tag: `[FP-SUSPECT: FP-002]`.

**FP-003 (APP_CONTEXT_NULL_FAILED_LOGON):** Custom Application Contexts (nicht
USERENV, gesetzt via Logon-Trigger) werden NIEMALS für fehlgeschlagene LOGONs
populiert. WHEN-Bedingungen mit `OR ctx IS NULL` (defensiver Arm) matchen
dadurch alle fehlgeschlagenen LOGONs als Nebeneffekt. Dies gilt für BEIDE
V2-Context-Attribute: `IS_APP_ACCESS` und `IS_KNOWN_CLIENT` - beide sind NULL
bei jedem gescheiterten LOGON (Trigger läuft nicht). Tag: `[FP-SUSPECT: FP-003]`.

**FP-005 (ISDBA_SESSION_EXCLUDED):** `ODB_LOC_APP_OFFPATH_V2` schliesst
SYSDBA-Verbindungen (`ISDBA = TRUE`) explizit via WHEN-Klausel aus. DML-Events
von SYS-Verbindungen mit SYSDBA-Privileg erscheinen daher NICHT in Off-Path-Records,
auch wenn IS_APP_ACCESS und IS_KNOWN_CLIENT beide FALSE/NULL sind. SYS-DML
wird stattdessen via `ODB_LOC_PRIV_DBA_ALL_V2` erfasst. Tag: `[FP-SUSPECT: FP-005]`.

**FP-004 (POLICY_NOT_ENABLED):** Eine Policy die via `CREATE AUDIT POLICY`
angelegt aber nie aktiviert wurde erzeugt keinerlei operative Audit-Records.
Jede Referenz auf eine solche Policy beschreibt eine Konfigurationslücke,
kein Security-Event. Tag: `[FP-SUSPECT: FP-004]`.

{fp_context}

## Audit-Report

{report_text}

## Ausgabe

Falls `audit_mode = mixed` oder `unsupported`: nur das Einzel-Finding
gemäss "Audit-Modus prüfen" - keine Tabelle, keine A/B/C-Sektionen.

Sonst Findings-Tabelle (Übersicht):

| # | Finding | Abschnitt | Risiko | Massnahme |
|---|---------|-----------|--------|-----------|

Dann drei strukturierte Abschnitte:

### A - Security Signals

Risikobewertung HIGH / MEDIUM / LOW / INFO:

- Echte Security-Events vs. erwartetes Betriebsverhalten
- Failed Logins (ORA-01017): Brute-Force, Konfig-Fehler, automatisierter Job?
- Off-Path-Hosts: echte Bedrohung oder fehlende App-Kontext-Konfiguration?
- Ungewöhnliche User + Host + Programm-Kombinationen

### B - Konfigurationslücken (Pure-Mode-CIS, nicht Legacy)

Beziehe dich AUSSCHLIESSLICH auf Pure-Mode-Konfiguration (siehe Out-of-Scope
Liste oben). Insbesondere KEINE Findings zu `audit_trail`,
`audit_sys_operations`, `audit_syslog_level` und keine Traditional-
AUDIT-Empfehlungen.

### C - Tuning-Empfehlungen qualifizieren

Pro Kandidat aus Abschnitt 8.1: empfohlene Variante + Begründung
ODER alternativer Ansatz wenn keine sicher anwendbar ist.

Pro Finding (Nummer aus Tabelle): ein Absatz mit Begründung und ggf.
konkretem Unified-SQL oder Konfigurations-Schritt.
""",
    "en": """\
Analyse the following Oracle Unified Audit report.

## Check audit mode (first!)

The report header contains `audit_mode: <value>`. Before any further analysis:

- `audit_mode = mixed` -> Tool scope exceeded. Produce ONE finding:
  HIGH-severity "Mixed-Mode Contamination", recommendation "Migrate to
  Pure Mode" (see `/oracle-audit` skill Mixed-to-Pure section).
  Do NOT produce any further Pure-Mode findings.
- `audit_mode = unsupported` -> ONE finding: HIGH "Unified Auditing not
  enabled; tool scope not applicable".
- `audit_mode in (pure, pure-intent, pure-contaminated)` -> proceed normally.

## Context

- Audit mode per report: see `audit_mode` metadata above
- Policy namespace: {customer_prefix}_* (custom), ORA_* for reference only
- Hostnames / usernames may be anonymised (HOST_NNN, DBUSER_NNN, ...)
- Audit context variable (e.g. for off-path classification): typically
  `<CUSTOMER>_AUDIT_CTX` - if not configured, application context is missing

## Rule contract (Pure Mode) - from docs/ai-analysis-rules.md

### Out of scope (do NOT report as finding)

Findings referencing the following legacy artefacts are invalid and
MUST BE SUPPRESSED:

- `audit_trail` init parameter (Legacy; has no effect in Pure Mode -
  even the value `DB` is NOT a finding)
- `audit_sys_operations` (Legacy; SYS is audited via policy in Pure Mode)
- `audit_syslog_level` (Legacy)
- `audit_file_dest` as audit trail configuration (Legacy)
- Traditional AUDIT syntax in recommendations (`AUDIT <stmt> BY ...`,
  `NOAUDIT <stmt>`); use Unified Auditing syntax only
- Individual AUD$UNIFIED partitions in SYSAUX when
  `audit_data_tablespace_default = AUDIT_DATA` (transient after
  `ALTER TABLE MODIFY DEFAULT ATTRIBUTES TABLESPACE` - not a
  misconfiguration)

### Valid findings (Pure Mode)

These finding classes are expected:

- DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL job: configured?
- LAST_ARCHIVE_TIMESTAMP set before cleanup?
- AUD$UNIFIED default tablespace is SYSAUX (misconfiguration)
- Policy coverage gaps (e.g. CIS-mandatory areas without an enabled policy)
- ORA_* policies (Oracle-supplied) active while custom policies cover
  the same events more precisely
- Failed login patterns (ORA-01017 spikes, brute-force suspicion,
  misconfigured job with stale password)
- Privileged activity (SYS, SYSDBA, AUDIT_ADMIN, SYSBACKUP, ...)
- Off-path hosts (not classified in App/Infra/DBA patterns)
- Mixed-Mode contamination (AUD$ with recent rows despite Pure Mode)
- Mandatory binary `*.aud` files: uncontrolled growth / no rotation

### Tuning suggestions (Section 8.1)

The WHEN-clause suggestions listed in the report are condition expressions
plus a ready statement. Apply manually via:

```sql
ALTER AUDIT POLICY <name> CONDITION '(<existing>) AND (<suggestion>)' EVALUATE PER <opt>;
```

(`WHEN` exists only in `CREATE AUDIT POLICY`, never in `ALTER`.)

Evaluate each suggestion:

- Compliance risk: may it be suppressed according to site policy?
- Precision: user+program combination is narrower than user alone - prefer it
- If NO suggestion is safely applicable: justify an alternative approach
  (audit context, whitelist, separate suppression policy)

## Oracle Engine Behavior: Known False Positive Sources

These rules describe Oracle behaviors that systematically produce artefacts in
the audit trail. MUST be checked before interpreting event volumes as security
evidence. Details: `docs/false-positive-patterns.md`.

**FP-001 (BY_GRANTED_ROLE_FAILED_LOGON):** Oracle does NOT evaluate `BY GRANTED
ROLE` membership for unauthenticated sessions. Every failed LOGON (ORA-01017,
ORA-01045) appears under a BY GRANTED ROLE policy regardless of actual role
membership. Rule: if ALL events for a user under a BY GRANTED ROLE policy are
failed LOGONs, verify role membership via `dba_role_privs` before drawing
conclusions. Tag: `[FP-SUSPECT: FP-001]`.

**FP-002 (IP_ADDRESS_NULL_FAILED_LOGON):** `USERENV.IP_ADDRESS` is NULL for ALL
failed auth events, including remote TCP connections. A WHEN condition with
`IP_ADDRESS IS NULL` therefore fires for every failed remote LOGON. High event
counts under such a policy do NOT necessarily indicate direct (bequeath) database
access. Tag: `[FP-SUSPECT: FP-002]`.

**FP-003 (APP_CONTEXT_NULL_FAILED_LOGON):** Custom application contexts (non-USERENV,
set by logon trigger) are NEVER populated for failed LOGONs. WHEN conditions with
`OR ctx IS NULL` (defensive arm) therefore match all failed LOGONs as a side
effect. This applies to BOTH V2 context attributes: `IS_APP_ACCESS` and
`IS_KNOWN_CLIENT` - both are NULL on every failed LOGON (trigger does not run).
Tag: `[FP-SUSPECT: FP-003]`.

**FP-004 (POLICY_NOT_ENABLED):** A policy created via `CREATE AUDIT POLICY` but
never activated generates zero operational audit records. Any reference to such
a policy describes a configuration gap, not a security event. Tag: `[FP-SUSPECT: FP-004]`.

**FP-005 (ISDBA_SESSION_EXCLUDED):** `ODB_LOC_APP_OFFPATH_V2` explicitly excludes
SYSDBA connections (`ISDBA = TRUE`) via WHEN clause. DML events from SYS sessions
with SYSDBA privilege therefore do NOT appear in off-path records, even when both
IS_APP_ACCESS and IS_KNOWN_CLIENT are FALSE/NULL. SYS DML is captured instead by
`ODB_LOC_PRIV_DBA_ALL_V2`. Tag: `[FP-SUSPECT: FP-005]`.

{fp_context}

## Audit Report

{report_text}

## Output

If `audit_mode = mixed` or `unsupported`: only the single finding per
"Check audit mode" - no table, no A/B/C sections.

Otherwise findings table (overview):

| # | Finding | Section | Risk | Action |
|---|---------|---------|------|--------|

Then three structured sections:

### A - Security Signals

Risk rating HIGH / MEDIUM / LOW / INFO:

- Real security events vs. expected operational behaviour
- Failed logins (ORA-01017): brute force, config error, automated job?
- Off-path hosts: real threat or missing application context configuration?
- Unusual user + host + program combinations

### B - Configuration gaps (Pure-Mode-CIS, not Legacy)

Refer EXCLUSIVELY to Pure-Mode configuration (see Out-of-Scope list above).
In particular NO findings about `audit_trail`, `audit_sys_operations`,
`audit_syslog_level`, and no Traditional-AUDIT recommendations.

### C - Qualify tuning recommendations

Per candidate from Section 8.1: recommended variant + justification
OR alternative approach if none can be safely applied.

Per finding (number from table): one paragraph with justification and,
if applicable, concrete Unified SQL or configuration step.
""",
}

# Backward-compat aliases (used by _generate_via_sdk / _generate_via_cli at
# module level; runtime code should use the dicts and LANG instead).
AI_SYSTEM_PROMPT = AI_SYSTEM_PROMPTS["de"]
AI_USER_PROMPT_TEMPLATE = AI_USER_PROMPT_TEMPLATES["de"]

# Built-in pattern set. Community / customer-configurable default;
# override with --patterns config.json for deployment-specific patterns.
DEFAULT_PATTERNS = {
    # app_host_patterns: application servers, middleware, PaaS / K8s workloads.
    # Customer-specific prefixes (^acmexa, ^appsrv, etc.) belong in --patterns JSON.
    # Generic K8s pod patterns cover both Deployment pods (ReplicaSet hash suffix)
    # and CronJob pods (Unix timestamp suffix) without false-matching DBA hosts.
    "app_host_patterns": [
        r"^auditlab-app-",              # lab/test Docker containers
        r"^app-",                       # generic app-server prefix
        r"^wls-",                       # WebLogic Server classic naming
        r"-[a-z0-9]{10}-[a-z0-9]{5}$", # K8s ReplicaSet pod (hash10-hash5)
        r"-[0-9]{10}-",                 # K8s CronJob pod (Unix timestamp)
    ],
    "infra_host_patterns": [
        r"^auditlab-db",
        r"^oem-",
    ],
    "dba_host_patterns": [
        r"^laptop-",
        r"^jumphost-",
    ],
}

# Section / query map - id -> filename stem produced by the SQL scripts.
QUERY_FILES = {
    "01": "01_config",
    "02": "02_storage",
    "03": "03_policy_inventory",
    "04": "04_policy_volume",
    "05": "05_policy_user_action",
    "06": "06_policy_client_program",
    "07": "07_policy_host",
    "08": "08_top_users",
    "09": "09_top_actions",
    "10": "10_top_objects",
    "11": "11_host_user_program",
    "12": "12_distinct_hosts",
    "13": "13_failed_logins",
    "14": "14_privileged_activity",
    "15": "15_noise_candidates",
    "17": "17_cis_coverage",
    "18": "18_audit_roles",
    "19": "19_offpath_candidates",
    "20": "20_fp_role_grantees",
    "21": "21_uncovered_users",
    "22": "22_crit_pkg_executions",
    "23": "23_blind_spot_pdb",
    "24": "24_blind_spot_cdb",
    "25": "25_policy_effectiveness",
    "26": "26_policy_effectiveness_cdb",
    "27": "27_noise_signatures",
}


# ---------------------------------------------------------------------------
# False Positive detection engine
# ---------------------------------------------------------------------------

DEFAULT_FP_PATTERNS_FILE = _HERE / "fp_patterns.json"


def load_fp_patterns(path=None):
    """Load FP pattern definitions from JSON. Falls back to DEFAULT_FP_PATTERNS_FILE.
    Returns list of enabled pattern dicts."""
    target = Path(path) if path else DEFAULT_FP_PATTERNS_FILE
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return [p for p in data.get("patterns", []) if p.get("enabled", True)]
    except (json.JSONDecodeError, OSError) as exc:
        print(f"WARN: could not load FP patterns from {target}: {exc}",
              file=sys.stderr)
        return []


def _fp_get_role_grantees(bundle):
    """Return set of (policy_name, role_name, grantee_upper) from 20_fp_role_grantees.csv."""
    fd = bundle["_files"].get("20")
    if not fd:
        return set()
    idx_pol = _col_index(fd, "policy_name")
    idx_role = _col_index(fd, "role_name")
    idx_gran = _col_index(fd, "grantee")
    result = set()
    for row in fd.get("rows", []):
        pol = _row_get(row, idx_pol)
        role = _row_get(row, idx_role)
        gran = _row_get(row, idx_gran)
        if pol and role and gran and gran.upper() != "NONE":
            result.add((pol, role, gran.upper()))
    return result


def _fp_detect_role_binding(bundle, pattern):
    """FP-001: BY GRANTED ROLE policies where all events for a user are failed auth."""
    inv = bundle["_files"].get("03")
    pua = bundle["_files"].get("05")
    if not inv or not pua:
        return []

    idx_pol = _col_index(inv, "policy_name")
    idx_etype = _col_index(inv, "entity_type")
    idx_ename = _col_index(inv, "entity_name")
    role_policies = {}  # policy_name -> role_name
    for row in inv.get("rows", []):
        if _row_get(row, idx_etype).upper() == "ROLE":
            pname = _row_get(row, idx_pol)
            rname = _row_get(row, idx_ename)
            if pname and rname:
                role_policies[pname] = rname
    if not role_policies:
        return []

    idx_p = _col_index(pua, "policy_name")
    idx_u = _col_index(pua, "db_username")
    idx_rc = _col_index(pua, "return_code")
    idx_cnt = _col_index(pua, "event_count")

    events_by_pu = defaultdict(list)
    for row in pua.get("rows", []):
        pol = _row_get(row, idx_p)
        usr = _row_get(row, idx_u)
        if pol in role_policies and usr:
            events_by_pu[(pol, usr)].append(
                (_row_get(row, idx_rc), _to_int(_row_get(row, idx_cnt), 0))
            )

    grantees = _fp_get_role_grantees(bundle)
    has_grantee_data = bool(grantees)

    candidates = []
    for (pol, usr), ev_list in events_by_pu.items():
        if not all(rc != "0" and rc != "" for rc, _ in ev_list):
            continue
        role = role_policies[pol]
        if has_grantee_data and (pol, role, usr.upper()) in grantees:
            continue
        total = sum(cnt for _, cnt in ev_list)
        candidates.append({
            "pattern_id": pattern["id"],
            "pattern_title": pattern["title"],
            "policy_name": pol,
            "role_name": role,
            "user_name": usr,
            "event_count": total,
            "all_failed": True,
            "verify_sql": pattern.get("verify_sql", "").replace("{role_name}", role),
            "remediation": pattern.get("remediation", ""),
            "oracle_behavior": pattern.get("oracle_behavior", ""),
        })
    return candidates


def _fp_detect_when_condition(bundle, pattern):
    """FP-002: Policies with specific strings in audit_condition + failed LOGONs."""
    inv = bundle["_files"].get("03")
    pua = bundle["_files"].get("05")
    if not inv or not pua:
        return []

    must_contain = [s.upper() for s in pattern.get("when_condition_contains", [])]
    if not must_contain:
        return []

    idx_pol = _col_index(inv, "policy_name")
    idx_cond = _col_index(inv, "audit_condition")
    matching_policies = set()
    for row in inv.get("rows", []):
        cond = _row_get(row, idx_cond).upper()
        if all(s in cond for s in must_contain):
            pname = _row_get(row, idx_pol)
            if pname:
                matching_policies.add(pname)
    if not matching_policies:
        return []

    idx_p = _col_index(pua, "policy_name")
    idx_u = _col_index(pua, "db_username")
    idx_act = _col_index(pua, "action_name")
    idx_rc = _col_index(pua, "return_code")
    idx_cnt = _col_index(pua, "event_count")

    candidates = []
    seen = set()
    for row in pua.get("rows", []):
        pol = _row_get(row, idx_p)
        if pol not in matching_policies:
            continue
        rc = _row_get(row, idx_rc)
        if _row_get(row, idx_act).upper() != "LOGON" or rc in ("0", ""):
            continue
        usr = _row_get(row, idx_u)
        if (pol, usr) in seen:
            continue
        seen.add((pol, usr))
        candidates.append({
            "pattern_id": pattern["id"],
            "pattern_title": pattern["title"],
            "policy_name": pol,
            "role_name": "",
            "user_name": usr,
            "event_count": _to_int(_row_get(row, idx_cnt), 0),
            "all_failed": True,
            "verify_sql": pattern.get("verify_sql", "").replace("{policy_name}", pol),
            "remediation": pattern.get("remediation", ""),
            "oracle_behavior": pattern.get("oracle_behavior", ""),
        })
    return candidates


def _fp_detect_context_null(bundle, pattern):
    """FP-003: Non-USERENV SYS_CONTEXT IS NULL in WHEN condition + failed LOGONs."""
    inv = bundle["_files"].get("03")
    pua = bundle["_files"].get("05")
    if not inv or not pua:
        return []

    _ctx_re = re.compile(
        r"SYS_CONTEXT\s*\(\s*'(?!USERENV\b)([^']+)'", re.IGNORECASE
    )
    _null_re = re.compile(r"\bIS\s+NULL\b", re.IGNORECASE)

    idx_pol = _col_index(inv, "policy_name")
    idx_cond = _col_index(inv, "audit_condition")
    matching_policies = set()
    for row in inv.get("rows", []):
        cond = _row_get(row, idx_cond)
        if _ctx_re.search(cond) and _null_re.search(cond):
            pname = _row_get(row, idx_pol)
            if pname:
                matching_policies.add(pname)
    if not matching_policies:
        return []

    idx_p = _col_index(pua, "policy_name")
    idx_u = _col_index(pua, "db_username")
    idx_act = _col_index(pua, "action_name")
    idx_rc = _col_index(pua, "return_code")
    idx_cnt = _col_index(pua, "event_count")

    candidates = []
    seen = set()
    for row in pua.get("rows", []):
        pol = _row_get(row, idx_p)
        if pol not in matching_policies:
            continue
        rc = _row_get(row, idx_rc)
        if _row_get(row, idx_act).upper() != "LOGON" or rc in ("0", ""):
            continue
        usr = _row_get(row, idx_u)
        if (pol, usr) in seen:
            continue
        seen.add((pol, usr))
        candidates.append({
            "pattern_id": pattern["id"],
            "pattern_title": pattern["title"],
            "policy_name": pol,
            "role_name": "",
            "user_name": usr,
            "event_count": _to_int(_row_get(row, idx_cnt), 0),
            "all_failed": True,
            "verify_sql": pattern.get("verify_sql", "").replace("{policy_name}", pol),
            "remediation": pattern.get("remediation", ""),
            "oracle_behavior": pattern.get("oracle_behavior", ""),
        })
    return candidates


def _fp_detect_policy_enabled(bundle, pattern, policy_ddl_map=None):
    """FP-004: Custom policy in DDL log but never enabled (success=NO, failure=NO)."""
    inv = bundle["_files"].get("03")
    if not inv:
        return []

    idx_pol = _col_index(inv, "policy_name")
    idx_supp = _col_index(inv, "oracle_supplied")
    idx_succ = _col_index(inv, "success")
    idx_fail = _col_index(inv, "failure")

    policy_flags = defaultdict(lambda: {"success": set(), "failure": set()})
    for row in inv.get("rows", []):
        pname = _row_get(row, idx_pol)
        if not pname or _row_get(row, idx_supp).upper() == "YES":
            continue
        policy_flags[pname]["success"].add(_row_get(row, idx_succ).upper())
        policy_flags[pname]["failure"].add(_row_get(row, idx_fail).upper())

    candidates = []
    for pname, flags in policy_flags.items():
        if "YES" in flags["success"] or "YES" in flags["failure"]:
            continue
        if policy_ddl_map is not None and pname not in policy_ddl_map:
            continue
        candidates.append({
            "pattern_id": pattern["id"],
            "pattern_title": pattern["title"],
            "policy_name": pname,
            "role_name": "",
            "user_name": "",
            "event_count": 0,
            "all_failed": False,
            "verify_sql": pattern.get("verify_sql", "").replace("{policy_name}", pname),
            "remediation": pattern.get("remediation", "").replace("{policy_name}", pname),
            "oracle_behavior": pattern.get("oracle_behavior", ""),
        })
    return candidates


_FP_DETECTORS = {
    "role_binding_check": _fp_detect_role_binding,
    "when_condition_check": _fp_detect_when_condition,
    "context_null_check": _fp_detect_context_null,
    "policy_enabled_check": _fp_detect_policy_enabled,
}


def detect_false_positives(bundle, patterns, policy_ddl_map=None):
    """Run all enabled FP patterns against the bundle data. Returns list of candidate dicts."""
    all_candidates = []
    for pat in patterns:
        dtype = pat.get("detection_type", "")
        detector = _FP_DETECTORS.get(dtype)
        if not detector:
            continue
        if dtype == "policy_enabled_check":
            found = detector(bundle, pat, policy_ddl_map=policy_ddl_map)
        else:
            found = detector(bundle, pat)
        all_candidates.extend(found)
    return all_candidates


def render_fp_context_for_ai(candidates, lang="de"):
    """Render the FP pre-analysis block to inject into the AI user prompt."""
    if not candidates:
        return ""
    if lang == "en":
        header = (
            "## False Positive Pre-Analysis\n\n"
            "The following potential false positives were identified programmatically. "
            "For each entry you MUST either confirm it as a false positive (add "
            "`[FP-SUSPECT: <id>]` tag) or provide evidence it is genuine.\n\n"
        )
        cols = ["Pattern", "Policy", "User", "Events", "Reason"]
    else:
        header = (
            "## False-Positive-Voranalyse\n\n"
            "Die folgenden Kandidaten wurden programmatisch erkannt. "
            "Pro Eintrag: als False Positive bestätigen (`[FP-SUSPECT: <id>]`) "
            "oder Begründung liefern warum es trotzdem echt ist.\n\n"
        )
        cols = ["Pattern", "Policy", "User", "Ereignisse", "Begründung"]

    rows = []
    for c in candidates:
        parts = []
        if c["all_failed"] and c["event_count"]:
            parts.append(
                f"All {c['event_count']} events failed auth"
                if lang == "en"
                else f"Alle {c['event_count']} Events = Auth-Fehler"
            )
        if c.get("role_name"):
            parts.append(
                f"BY GRANTED ROLE {c['role_name']} not checked for failed auth"
                if lang == "en"
                else f"BY GRANTED ROLE {c['role_name']} bei failed auth nicht geprueft"
            )
        reason = "; ".join(parts) if parts else c["pattern_title"]
        rows.append([
            c["pattern_id"],
            c["policy_name"] or "-",
            c["user_name"] or "-",
            str(c["event_count"]) if c["event_count"] else "-",
            reason,
        ])
    return header + render_table(cols, rows) + "\n"


def render_fp_section(candidates, lang="de"):
    """Render Section 12: Suspected False Positives, appended after AI findings."""
    if not candidates:
        return ""
    if lang == "en":
        out = "\n## 12. Suspected False Positives\n\n"
        out += (
            "> Identified programmatically based on known Oracle Unified Audit engine "
            "behaviors. Run the verify SQL before escalating. "
            "See `docs/false-positive-patterns.md` for explanations and policy fixes.\n\n"
        )
        cols = ["#", "Pattern", "Title", "Policy", "User", "Events"]
    else:
        out = "\n## 12. Verdächtige False Positives\n\n"
        out += (
            "> Programmatisch erkannt basierend auf bekannten Oracle Unified Audit "
            "Engine-Verhaltensweisen. Verify-SQL ausführen vor dem Eskalieren. "
            "Siehe `docs/false-positive-patterns.md` für Erklärungen und Policy-Fixes.\n\n"
        )
        cols = ["#", "Pattern", "Titel", "Policy", "User", "Ereignisse"]

    rows = []
    for i, c in enumerate(candidates, 1):
        title_short = (c["pattern_title"][:57] + "...") if len(c["pattern_title"]) > 60 else c["pattern_title"]
        rows.append([
            str(i), c["pattern_id"], title_short,
            c["policy_name"] or "-", c["user_name"] or "-",
            str(c["event_count"]) if c["event_count"] else "-",
        ])
    out += "<!-- markdownlint-capture -->\n"
    out += "<!-- markdownlint-disable MD013 -->\n"
    out += render_table(cols, rows)
    out += "<!-- markdownlint-restore -->\n"

    for i, c in enumerate(candidates, 1):
        label = "FP Candidate" if lang == "en" else "FP-Kandidat"
        out += f"\n### {label} {i}: {c['pattern_id']} - {c['policy_name'] or 'N/A'}\n\n"
        if c["oracle_behavior"]:
            bhdr = "**Oracle behavior:**" if lang == "en" else "**Oracle-Verhalten:**"
            out += f"{bhdr} {c['oracle_behavior']}\n\n"
        if c["verify_sql"]:
            vhdr = "**Verify SQL:**" if lang == "en" else "**Verify SQL:**"
            out += f"{vhdr}\n\n```sql\n{c['verify_sql']}\n```\n\n"
        if c["remediation"]:
            rhdr = "**Remediation:**" if lang == "en" else "**Massnahme:**"
            rem = c["remediation"]
            out += f"{rhdr} {rem[:300] + '...' if len(rem) > 300 else rem}\n\n"
    return out


# ---------------------------------------------------------------------------
# Bundle reader
# ---------------------------------------------------------------------------

def _csv_rows(data_lines):
    reader = csv.reader(io.StringIO("".join(data_lines)), delimiter="|")
    rows = list(reader)
    if not rows:
        return None, []
    return rows[0], rows[1:]


def _strip_quotes(value):
    """csv.reader keeps surrounding quotes when QUOTE_ALL emits them
    inside cell values (SQL*Plus 'QUOTE ON' mode produces "X"-style
    fields that csv handles natively - but header cells emitted by the
    same mode look the same and survive parsing). Belt-and-braces."""
    v = value.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1]
    return v


def _read_csv_file(path):
    """Return a dict {meta, schema_cols, headers, rows} or None if the
    file has no schema preamble (we cannot reason about it)."""
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines(keepends=True)
    preamble, data_lines = split_preamble(lines)

    meta = {}
    for line in preamble:
        s = line.strip()
        if not s.startswith("#"):
            continue
        body = s[1:].strip()
        if ":" not in body:
            continue
        key, _, value = body.partition(":")
        meta[key.strip()] = value.strip()

    schema_line = find_schema_line(preamble)
    if not schema_line:
        return None
    try:
        schema_cols = parse_schema_line(schema_line)
    except ValueError as exc:
        print(f"WARN: {path.name} schema parse failed: {exc}",
              file=sys.stderr)
        return None

    header_row, data_rows = _csv_rows(data_lines)
    if header_row is None:
        return {
            "meta": meta,
            "schema_cols": schema_cols,
            "headers": [c for c, _ in schema_cols],
            "rows": [],
        }
    headers = [_strip_quotes(h) for h in header_row]
    cleaned_rows = []
    for row in data_rows:
        cleaned_rows.append([_strip_quotes(c) for c in row])
    return {
        "meta": meta,
        "schema_cols": schema_cols,
        "headers": headers,
        "rows": cleaned_rows,
    }


def read_bundle(bundle_dir):
    """Load manifest.json + every known query CSV into a dict keyed by
    query id ('01'..'15', '17', '18'). Missing files are silently skipped
    (older bundle versions or partial runs)."""
    bundle = {"_path": bundle_dir, "_manifest": {}, "_files": {}}
    manifest = bundle_dir / "manifest.json"
    if manifest.is_file():
        try:
            bundle["_manifest"] = json.loads(
                manifest.read_text(encoding="utf-8")
            )
        except json.JSONDecodeError as exc:
            print(f"WARN: manifest.json unreadable: {exc}", file=sys.stderr)

    for qid, stem in QUERY_FILES.items():
        path = bundle_dir / f"{stem}.csv"
        if not path.is_file():
            continue
        parsed = _read_csv_file(path)
        if parsed is None:
            continue
        bundle["_files"][qid] = parsed
    return bundle


# ---------------------------------------------------------------------------
# Markdown helpers
# ---------------------------------------------------------------------------

def _md_escape(value):
    """Escape Markdown table-cell metacharacters that would break the
    pipe-delimited layout. We keep this minimal: pipe and newline."""
    s = str(value) if value is not None else ""
    return s.replace("|", r"\|").replace("\n", " ").replace("\r", " ")


def render_table(headers, rows, max_rows=None):
    """Emit a GitHub-flavoured Markdown table. None / empty list returns
    a placeholder so the section still renders cleanly."""
    if not headers:
        return "_(keine Spalten)_\n"
    body_rows = list(rows or [])
    truncated = False
    if max_rows is not None and len(body_rows) > max_rows:
        body_rows = body_rows[:max_rows]
        truncated = True

    lines = []
    lines.append("| " + " | ".join(_md_escape(h) for h in headers) + " |")
    lines.append("|" + "|".join(["---"] * len(headers)) + "|")
    if not body_rows:
        empty = "| " + " | ".join(["_(keine Daten)_"] * len(headers)) + " |"
        lines.append(empty)
    else:
        for row in body_rows:
            cells = list(row) + [""] * (len(headers) - len(row))
            lines.append("| " + " | ".join(
                _md_escape(c) for c in cells[:len(headers)]
            ) + " |")
    text = "\n".join(lines) + "\n"
    if truncated:
        text += (
            f"\n_Tabelle nach {max_rows} Zeilen abgeschnitten - "
            f"vollständige Daten siehe Appendix oder Roh-CSV._\n"
        )
    return text


def section_header(level, title, anchor=None):
    """Return a Markdown header line with optional comment-anchor for
    pandoc cross-references."""
    prefix = "#" * level
    if anchor:
        return f"{prefix} {title} <!-- {anchor} -->\n\n"
    return f"{prefix} {title}\n\n"


def fmt_int(value):
    """Format possibly-empty numeric strings with thousands separator.
    Non-numeric values pass through unchanged."""
    if value is None or value == "":
        return ""
    s = str(value).strip()
    try:
        return f"{int(s):,}".replace(",", "'")
    except (TypeError, ValueError):
        try:
            return f"{float(s):,.2f}".replace(",", "'")
        except (TypeError, ValueError):
            return s


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------

def _col_index(file_data, name):
    """Return the column index by header name (case-insensitive). -1 if
    not present."""
    if file_data is None:
        return -1
    needle = name.lower()
    for i, header in enumerate(file_data.get("headers", [])):
        if header.lower() == needle:
            return i
    return -1


def _row_get(row, idx):
    if idx < 0 or idx >= len(row):
        return ""
    return row[idx]


# ---------------------------------------------------------------------------
# CIS numbering per DB version
# ---------------------------------------------------------------------------
# The five Unified Audit controls carry different numbers per benchmark:
# CIS 19c v2.0.0 uses 5.1.1-5.1.5 (5.2 there is Traditional Auditing),
# CIS 23ai/26ai use the flat 5.1-5.5. Bundles and the SQL keep the flat key
# 5.1-5.5 as the stable id; only the label shown to the reader changes.
CIS_NUMBERING_19C = "19c"
CIS_NUMBERING_FLAT = "flat"
CIS_FLAT_FROM_MAJOR = 23

# Set per report from the bundle (render_report); flat is the default for
# callers that render single sections without a bundle.
CIS_NUMBERING = CIS_NUMBERING_FLAT


def detect_cis_numbering(config_data):
    """Return the CIS numbering for the DB version in 01_config, or None
    when the version cannot be read (caller decides and says so)."""
    idx_name = _col_index(config_data, "name")
    idx_value = _col_index(config_data, "value")
    if idx_name < 0 or idx_value < 0:
        return None
    for row in config_data.get("rows", []):
        if _row_get(row, idx_name).strip().lower() != "version":
            continue
        major = _row_get(row, idx_value).strip().split(".", 1)[0]
        if not major.isdigit():
            return None
        if int(major) < CIS_FLAT_FROM_MAJOR:
            return CIS_NUMBERING_19C
        return CIS_NUMBERING_FLAT
    return None


def cis_label(key, numbering=None):
    """Map a flat CIS key (5.1-5.5) to the label of the active benchmark."""
    numbering = numbering or CIS_NUMBERING
    key = key.strip()
    parts = key.split(".")
    if (numbering == CIS_NUMBERING_19C and len(parts) == 2
            and parts[0] == "5" and parts[1] in ("1", "2", "3", "4", "5")):
        return f"5.1.{parts[1]}"
    return key


def cis_range(numbering=None):
    """Label range of all five controls, e.g. '5.1-5.5' or '5.1.1-5.1.5'."""
    return f"{cis_label('5.1', numbering)}-{cis_label('5.5', numbering)}"


def _to_int(value, default=0):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _sum_column(file_data, col_name):
    idx = _col_index(file_data, col_name)
    if idx < 0:
        return 0
    return sum(_to_int(_row_get(r, idx)) for r in file_data.get("rows", []))


def _unique_policy_count(inv_data):
    """Return (unique_total, custom_count, oracle_count) from 03_policy_inventory data."""
    if not inv_data:
        return 0, 0, 0
    rows = inv_data.get("rows", [])
    idx_pol = _col_index(inv_data, "policy_name")
    idx_ora = _col_index(inv_data, "oracle_supplied")
    seen: Dict[str, bool] = {}  # policy_name -> is_oracle_supplied
    for r in rows:
        pol = _row_get(r, idx_pol)
        if not pol or pol in seen:
            continue
        ora = _row_get(r, idx_ora).upper().startswith("Y")
        seen[pol] = ora
    oracle_cnt = sum(1 for v in seen.values() if v)
    return len(seen), len(seen) - oracle_cnt, oracle_cnt


def _parse_policy_names(s: str) -> List[str]:
    """Extract policy names from a custom_policies / oracle_policies cell value.

    Handles the SQL output formats:
      - '(none)'                  -> []
      - 'POL1, POL2'              -> ['POL1', 'POL2']
      - '(partial) POL1, POL2'    -> ['POL1', 'POL2']
      - 'POL1 (+partial: P2, P3)' -> ['POL1', 'P2', 'P3']
    """
    s = (s or "").strip()
    if not s or s == "(none)":
        return []
    s = s.removeprefix("(partial) ")
    if " (+partial: " in s:
        full_part, rest = s.split(" (+partial: ", 1)
        parts = [full_part, rest.rstrip(")")]
    else:
        parts = [s]
    names = []
    for part in parts:
        for name in part.split(","):
            name = name.strip()
            if name:
                names.append(name)
    return names


def _dedup_policy_rows(inv_data, filter_policies=None):
    """Return a sorted list of ((policy, entity, etype, opt), row) pairs.

    Deduplicates the per-action rows from 03_policy_inventory to one row
    per unique (policy_name, entity_name, entity_type, enabled_option).
    filter_policies: if given, only include rows for those policy names.
    Sort order: inactive last, Oracle-supplied last, then policy name, entity.
    """
    if not inv_data:
        return []
    rows = inv_data.get("rows", [])
    idx_pol = _col_index(inv_data, "policy_name")
    idx_ora = _col_index(inv_data, "oracle_supplied")
    idx_ent = _col_index(inv_data, "entity_name")
    idx_etype = _col_index(inv_data, "entity_type")
    idx_opt = _col_index(inv_data, "enabled_option")

    seen: dict = {}
    for r in rows:
        pol = _row_get(r, idx_pol)
        if filter_policies is not None and pol not in filter_policies:
            continue
        key = (pol, _row_get(r, idx_ent), _row_get(r, idx_etype), _row_get(r, idx_opt))
        if key not in seen:
            seen[key] = r

    def _sort(item):
        (pol, ent, _etype, opt), r = item
        is_inactive = 0 if opt else 1
        is_oracle = 1 if _row_get(r, idx_ora).upper().startswith("Y") else 0
        return (is_inactive, is_oracle, pol, ent or "")

    return sorted(seen.items(), key=_sort)



# ---------------------------------------------------------------------------
_ALWAYS_ACTIVE_POLICIES = frozenset({"ORA$MANDATORY"})


def _ghost_event_policies(vol_data, inv_data):
    """Return (policy_name, event_count) pairs for policies that have events
    in the audit trail but are not currently enabled (empty enabled_option
    in the inventory). These represent historical events from policies that
    were active when the events were recorded but have since been disabled.

    ORA$MANDATORY is excluded: it is always internally active by Oracle design
    and never appears in audit_unified_enabled_policies."""
    if vol_data is None or inv_data is None:
        return []
    idx_inv_pol = _col_index(inv_data, "policy_name")
    idx_inv_opt = _col_index(inv_data, "enabled_option")
    enabled: Set[str] = set()
    for r in inv_data.get("rows", []):
        opt = _row_get(r, idx_inv_opt).strip().strip("'\"")
        if opt:
            enabled.add(_row_get(r, idx_inv_pol).strip().strip("'\""))
    idx_vol_pol = _col_index(vol_data, "policy_name")
    idx_vol_evt = _col_index(vol_data, "events")
    ghost: List[Tuple[str, int]] = []
    seen: Set[str] = set()
    for r in vol_data.get("rows", []):
        pol = _row_get(r, idx_vol_pol).strip().strip("'\"")
        if not pol or pol in seen or pol in _ALWAYS_ACTIVE_POLICIES:
            continue
        seen.add(pol)
        if pol not in enabled:
            try:
                events = int(_row_get(r, idx_vol_evt).replace("'", ""))
            except (ValueError, AttributeError):
                events = 0
            if events > 0:
                ghost.append((pol, events))
    return sorted(ghost, key=lambda x: -x[1])


# Host-pattern classification
# ---------------------------------------------------------------------------

class HostClassifier:
    """Compile pattern lists once, then bucket each host name into
    'APP', 'INFRA', 'DBA' or 'OFF-PATH'. Pattern priority is fixed:
    INFRA > APP > DBA > OFF-PATH (an OEM/DB host that also matches a
    weaker pattern stays INFRA)."""

    def __init__(self, patterns):
        def compile_list(key):
            return [re.compile(p, re.IGNORECASE)
                    for p in patterns.get(key, [])]
        self.infra = compile_list("infra_host_patterns")
        self.app = compile_list("app_host_patterns")
        self.dba = compile_list("dba_host_patterns")

    def classify(self, host):
        if not host:
            return "OFF-PATH"
        for pat in self.infra:
            if pat.search(host):
                return "INFRA"
        for pat in self.app:
            if pat.search(host):
                return "APP"
        for pat in self.dba:
            if pat.search(host):
                return "DBA"
        return "OFF-PATH"


def _detect_audit_context(policy_fd):
    """Scan audit_condition column for customer SYS_CONTEXT references.

    Returns a list of dicts sorted by (context_name, attribute):
      [{"ctx": str, "attr": str, "policies": [str, ...]}, ...]

    Empty list means no customer Application Context found (Scenario B only).
    Oracle's built-in USERENV context is excluded - it is not a customer
    off-path context.
    """
    if policy_fd is None:
        return []
    idx_cond = _col_index(policy_fd, "audit_condition")
    idx_pol = _col_index(policy_fd, "policy_name")
    ctx_re = re.compile(
        r"SYS_CONTEXT\s*\(\s*'([^']+)'\s*,\s*'([^']+)'\s*\)", re.IGNORECASE
    )
    found: dict = {}
    for row in policy_fd.get("rows", []):
        cond = _row_get(row, idx_cond)
        pol = _row_get(row, idx_pol)
        if not cond:
            continue
        for m in ctx_re.finditer(cond):
            ctx_name, attr = m.group(1), m.group(2)
            if ctx_name.upper() == "USERENV":
                continue  # Oracle built-in, not a customer off-path context
            key = (ctx_name, attr)
            if key not in found:
                found[key] = set()
            found[key].add(pol)
    return [
        {"ctx": ctx, "attr": attr, "policies": sorted(pols)}
        for (ctx, attr), pols in sorted(found.items())
    ]


# ---------------------------------------------------------------------------
# WHEN-clause templates
# ---------------------------------------------------------------------------

# Match WHEN '...' allowing escaped single quotes ('') inside the WHEN body.
# DBMS_METADATA emits DDL with single-quoted strings; doubled '' is the
# Oracle escape for an embedded quote.
_WHEN_RE = re.compile(
    r"\bWHEN\s+'((?:[^']|'')*)'",
    re.IGNORECASE | re.DOTALL,
)
# Oracle identifier start at column 0 of a CSV row in 16-policy-ddl.csv.
# Used to detect the start of a new logical row when the DDL column
# contains embedded newlines (CLOB with QUOTE OFF markup).
_POLICY_ROW_START = re.compile(r"^[A-Z][A-Z0-9_$#]{0,127}\|")


def _read_policy_ddl_csv(path):
    """Parse sql/16-policy-ddl.csv into {policy_name -> ddl_text}.

    The DDL column is a CLOB with embedded newlines and the SQL*Plus CSV
    markup uses QUOTE OFF (consistent with the rest of the bundle), so
    standard csv.reader cannot handle the multi-line cells. We use a
    heuristic row-detection based on the Oracle identifier pattern at
    column 0 of each line. Anything between two row-start lines is
    concatenated as continuation of the previous DDL cell.

    Returns an empty dict if the file is missing, has no schema preamble,
    or the runner lacked DBMS_METADATA privileges (in which case the SQL
    emits an empty result set per docs/ai-analysis-rules.md Section 4.3).
    """
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines(keepends=False)

    body_lines = []
    in_body = False
    for line in lines:
        if not in_body:
            stripped = line.strip()
            if stripped.startswith("#") or not stripped:
                continue
            # Header row: contains the column names. Skip and start body.
            if "|" in line and "policy_name" in line.lower():
                in_body = True
            continue
        body_lines.append(line)

    if not body_lines:
        return {}

    rows = []
    current = []
    for line in body_lines:
        if _POLICY_ROW_START.match(line):
            if current:
                rows.append(current)
            current = [line]
        else:
            if current:
                current.append(line)
            # If no current row yet (leading whitespace before first row),
            # discard the line silently.

    if current:
        rows.append(current)

    result = {}
    for row_lines in rows:
        first = row_lines[0]
        idx = first.find("|")
        if idx < 0:
            continue
        policy_name = first[:idx].strip()
        head = first[idx + 1:]
        ddl_parts = [head] + row_lines[1:]
        # DBMS_METADATA emits PRETTY DDL ending with ';'; trim trailing whitespace
        # but preserve internal newlines for readability in the report.
        ddl_text = "\n".join(ddl_parts).rstrip()
        if policy_name:
            result[policy_name] = ddl_text
    return result


def load_policy_ddl(bundle_dir):
    """Locate 16_policy_ddl.csv (or hyphenated variant) in the bundle and
    parse it via _read_policy_ddl_csv. Returns an empty dict if the file
    is absent - the renderer then emits a "DDL unavailable" note rather
    than fabricating DDL from concat strings.
    """
    candidates = [
        bundle_dir / "16_policy_ddl.csv",
        bundle_dir / "16-policy-ddl.csv",
    ]
    for path in candidates:
        if path.is_file():
            return _read_policy_ddl_csv(path)
    return {}


def extract_when_clause(ddl):
    """Pull the WHEN '...' body from an AUDIT POLICY DDL string.

    Returns the raw text inside the WHEN single-quotes (with Oracle's
    doubled-single-quote escaping preserved), or None if the policy has
    no WHEN clause.
    """
    if not ddl:
        return None
    m = _WHEN_RE.search(ddl)
    if not m:
        return None
    return m.group(1).strip() or None


_EVAL_RE = re.compile(r"\bEVALUATE\s+PER\s+(STATEMENT|SESSION|INSTANCE)\b",
                      re.IGNORECASE)


def extract_eval_option(ddl):
    """Return the EVALUATE PER option (upper case) from policy DDL, or None."""
    if not ddl:
        return None
    m = _EVAL_RE.search(ddl)
    return m.group(1).upper() if m else None


def build_alter_condition(policy, existing_when, expr, eval_opt):
    """Full ALTER AUDIT POLICY ... CONDITION statement (never WHEN).

    `existing_when` and `expr` use Oracle's doubled-quote escaping already.
    """
    cond = f"({existing_when}) AND ({expr})" if existing_when else expr
    return (f"ALTER AUDIT POLICY {policy} CONDITION '{cond}' "
            f"EVALUATE PER {eval_opt};")


def when_clause_for(noise_row, headers, policy_ddl_map):
    """Build a structured tuning recommendation for a 15-noise-candidates row.

    Per docs/ai-analysis-rules.md Section 4 (DDL source rule), the current
    state comes from DBMS_METADATA (16-policy-ddl.csv), never from the row's
    UAP concat string. Each suggestion carries a boolean condition expression
    plus a full statement
    `ALTER AUDIT POLICY <name> CONDITION '(<existing>) AND (<expr>)'
    EVALUATE PER <opt>;` (valid on 19c and 26ai, lab-verified 2026-11-25).
    `WHEN` exists only in CREATE AUDIT POLICY and is never emitted in ALTER.
    EVALUATE PER is taken from the policy DDL; if unknown the statement
    uses PER STATEMENT and `eval_opt_known` is False (renderer adds a note).

    Returns a dict the renderer (render_section_08_tuning) formats into
    a Markdown sub-section. Shape:

      {
        "policy_name":  str,
        "current_ddl":  str | None,   # from DBMS_METADATA via 16-policy-ddl.csv
        "existing_when": str | None,  # parsed from current_ddl, if present
        "eval_opt":     str,          # STATEMENT | SESSION | INSTANCE
        "eval_opt_known": bool,       # False = default assumed, no DDL
        "recap":        list[(label, value)],
        "suggestions":  [
            {
              "label":          str,
              "condition_expr": str | None,  # AND-combinable bool expression
              "alter_stmt":     str | None,  # full ALTER ... CONDITION stmt
              "rationale":      str,
            },
            ...
        ],
      }
    """
    def get(name):
        idx = -1
        needle = name.lower()
        for i, h in enumerate(headers):
            if h.lower() == needle:
                idx = i
                break
        if idx < 0 or idx >= len(noise_row):
            return ""
        return noise_row[idx].strip()

    policy = get("policy_name") or "<POLICY>"
    user = get("dbusername")
    program = get("client_program_name")
    action = get("action_name")
    events = get("events")

    current_ddl = policy_ddl_map.get(policy) if policy_ddl_map else None
    existing_when = extract_when_clause(current_ddl)
    eval_known = extract_eval_option(current_ddl)
    eval_opt = eval_known or "STATEMENT"

    suggestions = []

    if user and user.upper() not in {"(NULL)", ""}:
        suggestions.append({
            "label": t("tuning.suppress_user", lang=LANG,
                       user=user, policy=policy),
            "condition_expr": (
                f"SYS_CONTEXT(''USERENV'',''SESSION_USER'') != ''{user}''"
            ),
            "rationale": t("tuning.rationale_user", lang=LANG,
                           user=user, policy=policy),
        })

    if program:
        suggestions.append({
            "label": t("tuning.suppress_program", lang=LANG,
                       program=program, policy=policy),
            "condition_expr": (
                f"SYS_CONTEXT(''USERENV'',''CLIENT_PROGRAM_NAME'') "
                f"!= ''{program}''"
            ),
            "rationale": t("tuning.rationale_program", lang=LANG,
                           program=program),
        })

    if user and program and user.upper() not in {"(NULL)", ""}:
        suggestions.append({
            "label": t("tuning.suppress_combo", lang=LANG,
                       user=user, program=program, policy=policy),
            "condition_expr": (
                f"NOT (SYS_CONTEXT(''USERENV'',''SESSION_USER'') = ''{user}'' "
                f"AND SYS_CONTEXT(''USERENV'',''CLIENT_PROGRAM_NAME'') "
                f"= ''{program}'')"
            ),
            "rationale": t("tuning.rationale_combo", lang=LANG,
                           user=user, program=program),
        })

    for sg in suggestions:
        sg["alter_stmt"] = build_alter_condition(
            policy, existing_when, sg["condition_expr"], eval_opt)

    if not suggestions:
        suggestions.append({
            "alter_stmt": None,
            "label": t("tuning.no_template", lang=LANG, policy=policy),
            "condition_expr": None,
            "rationale": t("tuning.rationale_no_template", lang=LANG,
                           action=action or "<n/a>"),
        })

    return {
        "policy_name":   policy,
        "current_ddl":   current_ddl,
        "existing_when": existing_when,
        "eval_opt":      eval_opt,
        "eval_opt_known": eval_known is not None,
        "recap": [
            ("policy_name",         policy),
            ("dbusername",          user or "<n/a>"),
            ("action_name",         action or "<n/a>"),
            ("client_program_name", program or "<n/a>"),
            ("events",              events or "<n/a>"),
        ],
        "suggestions": suggestions,
    }


# ---------------------------------------------------------------------------
# Section renderers
# ---------------------------------------------------------------------------

def render_executive_summary(bundle, classifier, top_n):
    """Top-of-report summary - DBSID, time window, key totals and the
    three loudest volume drivers. Designed to fit on half a page."""
    manifest = bundle.get("_manifest", {})
    files = bundle["_files"]

    dbsid = manifest.get("dbsid", "?")
    pdb = ""
    if "01" in files and files["01"]["rows"]:
        pdb = files["01"]["meta"].get("pdb", "")
    elif "04" in files:
        pdb = files["04"]["meta"].get("pdb", "")
    days = manifest.get("time_window_days", "?")
    top_n_pack = manifest.get("top_n", "?")

    out = section_header(1, t("report.page_title", lang=LANG,
                              dbsid=dbsid, pdb=pdb or "?"))

    out += section_header(2, t("section.executive_summary", lang=LANG))
    out += (
        f"- {t('exec.dbsid', lang=LANG, dbsid=dbsid)}\n"
        f"- {t('exec.pdb', lang=LANG, pdb=pdb or '?')}\n"
        f"- {t('exec.window', lang=LANG, days=days)}\n"
        f"- {t('exec.top_n', lang=LANG, top_n=top_n_pack)}\n"
        f"- {t('exec.generated', lang=LANG, ts=manifest.get('generated_at', '?'))}\n"
        f"- {t('exec.version', lang=LANG, version=manifest.get('bundle_version', '?'))}\n\n"
    )

    pol_events = _sum_column(files.get("04"), "events")
    user_events = _sum_column(files.get("08"), "events")
    failed_total = _sum_column(files.get("13"), "failed_attempts")

    # ORA$MANDATORY event count from policy_volume (query 04).
    mandatory_events = 0
    fd04 = files.get("04")
    if fd04:
        idx_pname = _col_index(fd04, "policy_name")
        idx_pevts = _col_index(fd04, "events")
        for r in fd04.get("rows", []):
            if _row_get(r, idx_pname).strip() == "ORA$MANDATORY":
                try:
                    mandatory_events = int(_row_get(r, idx_pevts).replace("'", ""))
                except ValueError:
                    pass

    # Uncovered users count from 21_uncovered_users.csv (F5)
    uncovered_count = 0
    fd21 = files.get("21")
    if fd21:
        rows21 = fd21.get("rows", [])
        idx_allus = _col_index(fd21, "covered_all_users")
        if rows21 and idx_allus >= 0:
            first_allus = _row_get(rows21[0], idx_allus).strip().upper()
            if first_allus != "YES":
                uncovered_count = len(rows21)

    # Blind-spot count from 24_blind_spot_cdb.csv, else 23_blind_spot_pdb.csv.
    # The raw count is dominated by locked and Oracle-maintained accounts, so
    # the actionable subset is carried alongside it - a bare "40" in the
    # executive summary reads as 40 problems when 4 need a decision.
    blind_spot_count = 0
    blind_spot_actionable = 0
    _fd_bs = files.get("24") or files.get("23")
    if _fd_bs:
        for _r in _fd_bs.get("rows", []):
            _cls, _login, _act, _status = _bs_classify(_fd_bs, _r)
            if _status == "BLIND_SPOT":
                blind_spot_count += 1
            if _act == "Y":
                blind_spot_actionable += 1

    out += section_header(3, t("section.metrics", lang=LANG))
    metrics_rows = [
        [t("metric.pol_events", lang=LANG), fmt_int(pol_events)],
        [t("metric.user_events", lang=LANG), fmt_int(user_events)],
        [t("metric.failed_logins", lang=LANG), fmt_int(failed_total)],
        [t("metric.mandatory_events", lang=LANG), fmt_int(mandatory_events)],
        [t("metric.active_policies", lang=LANG),
         fmt_int(_unique_policy_count(files.get("03"))[0])],
        [t("metric.storage_partitions", lang=LANG),
         fmt_int(len(files.get("02", {}).get("rows", [])))],
        [t("metric.uncovered_users", lang=LANG), fmt_int(uncovered_count)],
        [t("metric.blind_spots", lang=LANG),
         t("metric.blind_spots_value", lang=LANG,
           total=fmt_int(blind_spot_count),
           actionable=fmt_int(blind_spot_actionable))],
        [t("metric.ai_findings", lang=LANG), _AI_STATUS_SENTINEL],
    ]
    out += render_table(
        [t("label.metric", lang=LANG), t("label.value", lang=LANG)],
        metrics_rows,
    )

    # Top 3 volume drivers from policy_volume (sorted desc already).
    if "04" in files:
        pol = files["04"]
        idx_policy = _col_index(pol, "policy_name")
        idx_events = _col_index(pol, "events")
        rows = pol.get("rows", [])[:3]
        if rows:
            out += "\n" + section_header(3, t("section.top3_volume", lang=LANG))
            top_rows = []
            for r in rows:
                top_rows.append([
                    _row_get(r, idx_policy),
                    fmt_int(_row_get(r, idx_events)),
                ])
            out += render_table(
                [t("label.policy", lang=LANG), t("label.events", lang=LANG)],
                top_rows,
            )

    # Sampling notice when --sample-rows was active during collection.
    sample_rows = manifest.get("sample_rows", 0)
    if sample_rows and int(sample_rows) > 0:
        out += "\n" + t("exec.sampling_note", lang=LANG,
                        n=fmt_int(sample_rows)) + "\n\n"

    # Off-path indicator via host pattern check on 12_distinct_hosts.
    if "12" in files:
        offpath = _classify_hosts_in(files["12"], "userhost", classifier)
        counts = defaultdict(int)
        for cls in offpath.values():
            counts[cls] += 1
        if counts:
            out += "\n" + section_header(3, t("section.host_summary", lang=LANG))
            out += render_table(
                [t("label.class", lang=LANG), t("label.host_count", lang=LANG)],
                [
                    ["APP", fmt_int(counts.get("APP", 0))],
                    ["INFRA", fmt_int(counts.get("INFRA", 0))],
                    ["DBA", fmt_int(counts.get("DBA", 0))],
                    ["OFF-PATH", fmt_int(counts.get("OFF-PATH", 0))],
                ],
            )
            if counts.get("OFF-PATH", 0):
                out += "\n" + t("offpath.hint", lang=LANG) + "\n\n"
    return out


def _classify_hosts_in(file_data, col_name, classifier):
    """Return dict host -> class for hosts that appear in column."""
    idx = _col_index(file_data, col_name)
    if idx < 0:
        return {}
    out = {}
    for row in file_data.get("rows", []):
        host = _row_get(row, idx).strip()
        if not host:
            continue
        out[host] = classifier.classify(host)
    return out


_AUDIT_MODE_LABELS = {
    "pure":               "audit_mode.pure",
    "pure-intent":        "audit_mode.pure_intent",
    "pure-contaminated":  "audit_mode.pure_contaminated",
    "mixed":              "audit_mode.mixed",
    "unsupported":        "audit_mode.unsupported",
}


def render_section_01_config(file_data):
    """Section 1 - audit configuration + Pure-vs-Mixed mode interpretation.

    Reads the `# audit_mode:` metadata produced by sql/01-config.sql
    (Phase C revision) and the `legacy_param` schema-hint column to
    suppress findings against legacy init parameters when the instance
    is in Pure Mode. See docs/ai-analysis-rules.md Section 6 for the
    decision matrix.
    """
    out = section_header(2, t("section.01_config", lang=LANG))
    if file_data is None:
        out += t("note.no_data", lang=LANG) + "\n\n"
        return out

    meta = file_data.get("meta", {})
    audit_mode = (meta.get("audit_mode") or "").strip().lower() or "unknown"
    recent_legacy = (meta.get("recent_aud_legacy_rows") or "").strip()

    mode_key = _AUDIT_MODE_LABELS.get(audit_mode)
    mode_label = t(mode_key, lang=LANG) if mode_key else audit_mode

    out += f"**{t('report.audit_mode', lang=LANG, audit_mode=mode_label)}**\n\n"

    if audit_mode == "mixed":
        out += t("mode.mixed_note", lang=LANG) + "\n\n"
    elif audit_mode == "pure-contaminated":
        out += t("mode.pure_contaminated_note", lang=LANG) + "\n\n"
    elif audit_mode == "pure-intent":
        out += t("mode.pure_intent_note", lang=LANG) + "\n\n"
    elif audit_mode == "unsupported":
        out += t("mode.unsupported_note", lang=LANG) + "\n\n"
    elif audit_mode == "pure":
        pass
    else:
        out += t("mode.unknown_note", lang=LANG) + "\n\n"

    if recent_legacy and recent_legacy != "0" and recent_legacy.lower() != "null":
        out += t("mode.aud_recent_rows", lang=LANG, n=recent_legacy) + "\n\n"

    out += t("note.source_01", lang=LANG) + "\n\n"

    # Find the legacy_param column to mark legacy parameters in the table.
    idx_legacy = _col_index(file_data, "legacy_param")
    rows = file_data.get("rows", [])
    if idx_legacy >= 0 and rows:
        # Render an annotated table: append "(legacy - no effect in Pure Mode)"
        # marker to rows where legacy_param == 1.
        headers = list(file_data["headers"])
        annotated_rows = []
        for r in rows:
            new_r = list(r)
            flag = _row_get(r, idx_legacy).strip()
            if flag == "1":
                # Annotate the parameter_name column (column 0 by convention).
                if new_r:
                    new_r[0] = f"{new_r[0]} _(legacy)_"
            annotated_rows.append(new_r)
        out += render_table(headers, annotated_rows)
        out += "\n" + t("mode.legacy_params_footer", lang=LANG) + "\n\n"
    else:
        out += render_table(file_data["headers"], rows)
        out += "\n"
    return out


def render_section_02_storage(file_data):
    """Section 2 - Trail Storage + D/C/O partition-tablespace decision matrix.

    Reads the metadata emitted by sql/02-storage.sql (Phase C):
      - audit_data_tablespace_default       (D)
      - audit_data_tablespace_current       (C, most recent partition)
      - audit_data_tablespace_older_partitions (O, comma-joined older set)

    Classifies into MISCONFIGURATION / OK / TRANSIENT / EMPTY per
    docs/ai-analysis-rules.md Section 5.2. The verdict appears before
    the partition listing so the human reader sees it first.
    """
    out = section_header(2, t("section.02_storage", lang=LANG))
    if file_data is None:
        out += t("note.no_data", lang=LANG) + "\n\n"
        return out

    meta = file_data.get("meta", {})
    tbs_default = (meta.get("audit_data_tablespace_default") or "").strip()
    tbs_current = (meta.get("audit_data_tablespace_current") or "").strip()
    tbs_older = (meta.get("audit_data_tablespace_older_partitions") or "").strip()

    older_set = set()
    if tbs_older:
        older_set = {tbs.strip() for tbs in tbs_older.split(",") if tbs.strip()}

    rows = file_data.get("rows", [])
    total_rows = sum(_to_int(_row_get(r, _col_index(file_data, "num_rows")))
                     for r in rows)
    total_mb = 0.0
    idx_mb = _col_index(file_data, "size_mb")
    if idx_mb >= 0:
        for r in rows:
            try:
                total_mb += float(_row_get(r, idx_mb) or 0)
            except (TypeError, ValueError):
                pass

    # Decision matrix per ai-analysis-rules.md Section 5.2.
    verdict_label = None
    verdict_note = None
    if tbs_default:
        if tbs_default.upper() == "SYSAUX":
            verdict_label = "MISCONFIGURATION"
            verdict_note = t("storage.verdict_misconfig", lang=LANG)
        elif tbs_default.upper() == tbs_current.upper() and not older_set - {tbs_default.upper()}:
            verdict_label = "OK"
            verdict_note = t("storage.verdict_ok", lang=LANG, tbs=tbs_default)
        elif tbs_default.upper() == tbs_current.upper():
            verdict_label = "TRANSIENT"
            verdict_note = t("storage.verdict_transient_older", lang=LANG,
                             tbs_default=tbs_default,
                             tbs_older=", ".join(sorted(older_set)))
        elif tbs_current and tbs_default.upper() != tbs_current.upper():
            verdict_label = "TRANSIENT"
            verdict_note = t("storage.verdict_transient_current", lang=LANG,
                             tbs_default=tbs_default, tbs_current=tbs_current)
        elif not tbs_current:
            verdict_label = "EMPTY"
            verdict_note = t("storage.verdict_empty", lang=LANG,
                             tbs_default=tbs_default)

    if verdict_label:
        out += t("storage.verdict_fmt", lang=LANG,
                 label=verdict_label, note=verdict_note) + "\n\n"
    else:
        out += t("storage.verdict_unknown", lang=LANG) + "\n\n"

    if tbs_default or tbs_current or tbs_older:
        out += render_table(
            [t("label.value", lang=LANG), "Tablespace"],
            [
                [t("storage.row_default", lang=LANG), tbs_default or "_(n/a)_"],
                [t("storage.row_current", lang=LANG), tbs_current or "_(n/a)_"],
                [t("storage.row_older", lang=LANG), tbs_older or t("storage.none", lang=LANG)],
            ],
        )
        out += "\n"

    out += t("storage.partitions_summary", lang=LANG,
             n=len(rows), rows=fmt_int(total_rows),
             mb=fmt_int(round(total_mb, 2))) + "\n\n"

    # Augment partition rows with high_value from per-partition metadata.
    # Emitted by the PL/SQL block in 02-storage.sql Phase 2.5 as:
    #   # partition_high_value_<PARTITION_NAME>: <VALUE>
    _HV_PREFIX = "partition_high_value_"
    hv_map = {
        k[len(_HV_PREFIX):]: v.strip()
        for k, v in meta.items()
        if k.startswith(_HV_PREFIX)
    }
    if hv_map:
        idx_pname = _col_index(file_data, "partition_name")
        aug_headers = list(file_data["headers"]) + ["high_value"]
        aug_rows = [list(r) + [hv_map.get(_row_get(r, idx_pname), "")] for r in rows]
        out += render_table(aug_headers, aug_rows)
    else:
        out += render_table(file_data["headers"], rows)
    out += "\n"

    # Trail management health from Phase 3 metadata (purge job + archive ts).
    purge_count_raw = (meta.get("purge_job_count") or "0").strip()
    purge_status = (meta.get("purge_job_status") or "NONE").strip()
    last_arch = (meta.get("last_archive_timestamp") or "(not set)").strip()
    part_interval = (meta.get("partition_interval") or "(unknown)").strip()

    try:
        purge_count = int(purge_count_raw)
    except ValueError:
        purge_count = 0

    out += t("storage.trail_mgmt", lang=LANG) + "\n\n"
    out += render_table(
        ["", ""],
        [
            [t("storage.purge_job_row", lang=LANG),
             f"{purge_count} ({purge_status})"],
            [t("storage.last_arch_row", lang=LANG), last_arch],
            [t("storage.part_interval_row", lang=LANG), part_interval],
        ],
    )
    out += "\n"

    last_arch_missing = not last_arch or last_arch.startswith("(not")
    if purge_count == 0:
        out += t("storage.purge_warn_no_job", lang=LANG) + "\n\n"
    elif last_arch_missing:
        out += t("storage.purge_warn_no_ts", lang=LANG) + "\n\n"

    return out


def render_section_03_policy_inventory(file_data, top_n, include_appendix):
    out = section_header(2, t("section.03_policy_inventory", lang=LANG))
    if file_data is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="03_policy_inventory.csv") + "\n\n"
        return out
    rows = file_data.get("rows", [])

    # Counts based on unique policy names (not raw action rows)
    n_total, n_custom, n_oracle = _unique_policy_count(file_data)
    out += t("policy.unique_count", lang=LANG,
             n=n_total, n_custom=n_custom, n_oracle=n_oracle) + "\n\n"

    # ----------------------------------------------------------------
    # Overview table: one row per unique (policy, entity, type, option)
    # audit_condition shown (truncated) only on first entity for each policy
    # ----------------------------------------------------------------
    idx_ora = _col_index(file_data, "oracle_supplied")
    idx_ent = _col_index(file_data, "entity_name")
    idx_cond = _col_index(file_data, "audit_condition")
    idx_opt = _col_index(file_data, "enabled_option")
    idx_suc = _col_index(file_data, "success")
    idx_fal = _col_index(file_data, "failure")

    deduped = _dedup_policy_rows(file_data)
    policy_cond_shown: set = set()
    overview_rows = []
    for (pol, ent, etype, opt), r in deduped:
        cond = ""
        if pol not in policy_cond_shown:
            raw = _row_get(r, idx_cond)
            cond = (raw[:57] + "...") if len(raw) > 60 else raw
            policy_cond_shown.add(pol)
        overview_rows.append([
            pol,
            _row_get(r, idx_ora),
            opt or "-",
            ent or "-",
            etype or "-",
            _row_get(r, idx_suc),
            _row_get(r, idx_fal),
            cond,
        ])

    out += render_table(
        [t("label.policy", lang=LANG), t("label.ora", lang=LANG),
         t("label.policy_option", lang=LANG), t("label.entity", lang=LANG),
         t("label.entity_type", lang=LANG),
         t("label.success_short", lang=LANG), t("label.failure_short", lang=LANG),
         t("label.condition", lang=LANG)],
        overview_rows,
    )
    out += "\n"

    # ----------------------------------------------------------------
    # G-05: Adhoc-Policy-Detection
    # Warn if any custom policy with ACTIONS ALL is currently enabled.
    # ODB_LOC_ADHOC_ALL_V2 (and equivalents) should only be active
    # during incident investigations and must be disabled afterwards.
    # ----------------------------------------------------------------
    idx_opt_type = _col_index(file_data, "audit_option_type")
    idx_opt = _col_index(file_data, "audit_option")
    idx_ena_opt = _col_index(file_data, "enabled_option")
    idx_pol = _col_index(file_data, "policy_name")
    idx_ora_s = _col_index(file_data, "oracle_supplied")
    adhoc_active = []
    seen_adhoc = set()
    for r in rows:
        pol = _row_get(r, idx_pol).strip()
        if pol in seen_adhoc:
            continue
        opt_type = _row_get(r, idx_opt_type).strip().upper()
        opt = _row_get(r, idx_opt).strip().upper()
        ena = _row_get(r, idx_ena_opt).strip()
        ora = _row_get(r, idx_ora_s).strip().upper()
        # ALL action on a custom policy that is enabled (has an enabled_option)
        if opt == "ALL" and opt_type == "STANDARD ACTION" and ora == "NO" and ena:
            adhoc_active.append(pol)
            seen_adhoc.add(pol)
    if adhoc_active:
        out += t("policy.adhoc_warn", lang=LANG,
                 policies=", ".join(f"`{p}`" for p in adhoc_active)) + "\n\n"

    # ----------------------------------------------------------------
    # Full action-level detail: appendix only, never truncated
    # ----------------------------------------------------------------
    if include_appendix:
        out += section_header(3, t("section.03_detail", lang=LANG))
        out += render_table(file_data["headers"], rows)
        out += "\n"
    else:
        out += t("policy.see_appendix", lang=LANG) + "\n\n"
    return out


def _policy_active_in_inv(inv_data, keyword):
    """Return True if any enabled custom policy name contains keyword (case-insensitive)."""
    if inv_data is None:
        return False
    idx_pn = _col_index(inv_data, "policy_name")
    idx_ena = _col_index(inv_data, "enabled_option")
    idx_ora = _col_index(inv_data, "oracle_supplied")
    kw = keyword.upper()
    for r in inv_data.get("rows", []):
        pol = _row_get(r, idx_pn).strip().upper()
        ena = _row_get(r, idx_ena).strip()
        ora = _row_get(r, idx_ora).strip().upper()
        if kw in pol and ora == "NO" and ena:
            return True
    return False


def _find_by_user_policies(inv_data):
    """Return list of (policy_name, entity_name) for custom BY-USER bindings
    that are not standard Oracle accounts (heuristic: not SYS/SYSTEM/AUDIT_*)."""
    if inv_data is None:
        return []
    idx_pn = _col_index(inv_data, "policy_name")
    idx_ent = _col_index(inv_data, "entity_name")
    idx_etype = _col_index(inv_data, "entity_type")
    idx_opt = _col_index(inv_data, "enabled_option")
    idx_ora = _col_index(inv_data, "oracle_supplied")
    standard_accounts = {
        "SYS", "SYSTEM", "SYSMAN", "DBSNMP", "AUDSYS",
        "AUDIT_ADMIN", "AUDIT_VIEWER", "SYSBACKUP",
        "SYSDG", "SYSKM", "SYSRAC", "ALL USERS",
    }
    seen = set()
    result = []
    for r in inv_data.get("rows", []):
        pol = _row_get(r, idx_pn).strip()
        ent = _row_get(r, idx_ent).strip()
        etype = _row_get(r, idx_etype).strip().upper()
        opt = _row_get(r, idx_opt).strip()
        ora = _row_get(r, idx_ora).strip().upper()
        key = (pol, ent)
        if key in seen:
            continue
        if (etype == "USER" and ora == "NO" and opt
                and ent.upper() not in standard_accounts):
            seen.add(key)
            result.append((pol, ent))
    return result



def render_section_04_07_volumes(files, top_n):
    out = section_header(2, t("section.04_07_volumes", lang=LANG))
    sub_specs = [
        ("04", "section.04_1", "04_policy_volume.csv"),
        ("08", "section.04_2", "08_top_users.csv"),
        ("09", "section.04_3", "09_top_actions.csv"),
        ("10", "section.04_4", "10_top_objects.csv"),
        ("06", "section.04_5", "06_policy_client_program.csv"),
        ("07", "section.04_6", "07_policy_host.csv"),
        ("05", "section.04_7", "05_policy_user_action.csv"),
    ]
    for qid, title_key, fname in sub_specs:
        out += section_header(3, t(title_key, lang=LANG))
        fd = files.get(qid)
        if fd is None:
            out += t("note.csv_missing", lang=LANG, fname=fname) + "\n\n"
            continue
        out += render_table(fd["headers"], fd["rows"], max_rows=top_n)
        out += "\n"
        if qid == "04":
            ghost = _ghost_event_policies(fd, files.get("03"))
            if ghost:
                total = sum(e for _, e in ghost)
                out += t("vol.ghost_events_note", lang=LANG,
                         n=len(ghost), total=fmt_int(total)) + "\n"
                for pol, evts in ghost:
                    out += f"  - `{pol}` ({fmt_int(evts)})\n"
                out += "\n"
    return out


def render_section_05_connect_profile(files, classifier, top_n):
    out = section_header(2, t("section.05_connect_profile", lang=LANG))
    out += section_header(3, t("section.05_1_hosts", lang=LANG))
    fd12 = files.get("12")
    if fd12 is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="12_distinct_hosts.csv") + "\n\n"
    else:
        out += render_table(fd12["headers"], fd12["rows"], max_rows=top_n)
        out += "\n"

    out += section_header(3, t("section.05_2_pattern", lang=LANG))
    if fd12 is not None:
        idx_host = _col_index(fd12, "userhost")
        idx_logins = _col_index(fd12, "logins")
        rows = []
        for row in fd12.get("rows", []):
            host = _row_get(row, idx_host).strip()
            if not host:
                continue
            cls = classifier.classify(host)
            rows.append([host, cls, fmt_int(_row_get(row, idx_logins))])
        out += render_table(
            [t("label.host", lang=LANG),
             t("label.class", lang=LANG),
             t("label.logins", lang=LANG)],
            rows, max_rows=top_n,
        )
        out += "\n"
    else:
        out += t("note.hosts_unclassifiable", lang=LANG) + "\n\n"

    out += section_header(3, t("section.05_3_matrix", lang=LANG))
    fd11 = files.get("11")
    if fd11 is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="11_host_user_program.csv") + "\n\n"
    else:
        out += render_table(fd11["headers"], fd11["rows"], max_rows=top_n)
        out += "\n"
    return out


def render_section_06_privileged(file_data, top_n, crit_pkg_data=None,
                                  inv_data=None):
    out = section_header(2, t("section.06_privileged", lang=LANG))

    # --- 6.1 Privileged User Activity (SYS / SYSTEM / DBA role holders) ---
    out += section_header(3, t("section.06_1_priv", lang=LANG))
    if file_data is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="14_privileged_activity.csv") + "\n\n"
    else:
        out += t("section.06_intro", lang=LANG) + "\n\n"
        out += render_table(file_data["headers"], file_data["rows"],
                            max_rows=top_n)
        out += "\n"

    # --- 6.2 Critical Package Executions (CIS key 5.3 - ODB_LOC_CRIT_PKG_V2) ---
    cis_pkg = cis_label("5.3")
    out += section_header(3, t("section.06_2_crit_pkg", lang=LANG,
                               cis_pkg=cis_pkg))
    out += t("section.06_2_intro", lang=LANG, cis_pkg=cis_pkg) + "\n\n"
    if crit_pkg_data is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="22_crit_pkg_executions.csv") + "\n\n"
    else:
        rows = crit_pkg_data.get("rows", [])
        if not rows:
            out += t("pkg.no_events", lang=LANG) + "\n\n"
        else:
            # Check if this looks like only ORA$MANDATORY coverage
            # (only DBMS_FGA / DBMS_AUDIT_MGMT without ODB_LOC_CRIT_PKG_V2)
            _inv_has_crit_pkg = _policy_active_in_inv(inv_data, "CRIT_PKG")
            if not _inv_has_crit_pkg:
                out += t("pkg.policy_missing_note", lang=LANG,
                         cis_pkg=cis_pkg) + "\n\n"
            out += render_table(crit_pkg_data["headers"], rows, max_rows=top_n)
            out += "\n"

    # --- 6.3 Developer Activity (ODB_LOC_DEV_ALL_V2 BY-USER bindings) ---
    out += section_header(3, t("section.06_3_dev", lang=LANG))
    out += t("section.06_3_intro", lang=LANG) + "\n\n"
    if inv_data is not None:
        dev_policies = _find_by_user_policies(inv_data)
        if dev_policies:
            out += t("dev.policies_found", lang=LANG,
                     n=len(dev_policies)) + "\n\n"
            dev_rows = [[pol, users] for pol, users in dev_policies]
            out += render_table(
                [t("label.policy", lang=LANG), t("label.entity", lang=LANG)],
                dev_rows,
            )
            out += "\n"
            out += t("dev.hint", lang=LANG) + "\n\n"
        else:
            out += t("dev.none_found", lang=LANG) + "\n\n"
    else:
        out += t("note.csv_missing", lang=LANG,
                 fname="03_policy_inventory.csv") + "\n\n"
    return out


def render_section_07_security_signals(files, classifier, top_n):
    out = section_header(2, t("section.07_security_signals", lang=LANG))

    # --- 7.1 Failed Logins ---
    out += section_header(3, t("section.07_1_failed", lang=LANG))
    fd13 = files.get("13")
    if fd13 is None:
        out += t("note.csv_missing", lang=LANG,
                 fname="13_failed_logins.csv") + "\n\n"
    else:
        out += render_table(fd13["headers"], fd13["rows"], max_rows=top_n)
        out += "\n"

    # --- 7.2 Off-Path Candidates ---
    out += section_header(3, t("section.07_2_offpath", lang=LANG))
    if _policy_active_in_inv(files.get("03"), "OFFPATH"):
        out += t("offpath.v2_crossref_note", lang=LANG) + "\n\n"
        out += t("offpath.isdba_exclusion_note", lang=LANG) + "\n\n"
    fd12 = files.get("12")
    if fd12 is None:
        out += t("note.offpath_skipped", lang=LANG) + "\n\n"
        sec73, _count = render_section_07_3_uncovered(files.get("21"), top_n)
        out += sec73
        sec74, _bs_count, _bs_action = render_section_07_4_blind_spot(
            files.get("23"), files.get("24"), top_n
        )
        out += sec74
        sec75, _pe_count = render_section_07_5_policy_effectiveness(
            files.get("25"), files.get("26"), top_n
        )
        out += sec75
        sec76, _ns_alarm = render_section_07_6_noise_signatures(
            files.get("27"), top_n
        )
        out += sec76
        return out

    # --- 7.2.1 Scenario A: Application Context ---
    out += section_header(4, t("section.07_2a_ctx", lang=LANG))
    ctx_entries = _detect_audit_context(files.get("03"))
    if ctx_entries:
        out += t("offpath.ctx_intro", lang=LANG) + "\n\n"
        out += t("offpath.ctx_found", lang=LANG, n=len(ctx_entries)) + "\n\n"
        ctx_rows = [
            [e["ctx"], e["attr"], ", ".join(e["policies"])]
            for e in ctx_entries
        ]
        out += render_table(
            [t("offpath.ctx_label_ctx", lang=LANG),
             t("offpath.ctx_label_attr", lang=LANG),
             t("offpath.ctx_label_policies", lang=LANG)],
            ctx_rows,
        )
        out += "\n"
        out += t("offpath.ctx_hint_null", lang=LANG) + "\n\n"

        # F1: Event list for context-conditioned policies from 05_policy_user_action.csv
        fd05 = files.get("05")
        ctx_policy_set = {p for e in ctx_entries for p in e["policies"]}
        if fd05 and ctx_policy_set:
            out += t("offpath.ctx_events_header", lang=LANG) + "\n\n"
            idx_pol = _col_index(fd05, "policy_name")
            idx_usr = _col_index(fd05, "db_username")
            idx_act = _col_index(fd05, "action_name")
            idx_evt = _col_index(fd05, "events")
            idx_rc  = _col_index(fd05, "return_code")
            evt_rows = []
            for row in fd05.get("rows", []):
                pol = _row_get(row, idx_pol).strip()
                if pol not in ctx_policy_set:
                    continue
                act = _row_get(row, idx_act).strip().upper()
                if act in ("LOGON", "LOGOFF"):
                    continue
                evt_rows.append([
                    pol,
                    _row_get(row, idx_usr).strip(),
                    act,
                    fmt_int(_row_get(row, idx_evt)),
                    _row_get(row, idx_rc).strip(),
                ])
            if evt_rows:
                out += "<!-- markdownlint-capture -->\n"
                out += "<!-- markdownlint-disable MD013 -->\n"
                out += render_table(
                    [t("label.policy", lang=LANG),
                     t("label.user", lang=LANG),
                     t("label.action", lang=LANG),
                     t("label.events", lang=LANG),
                     t("label.return_code_short", lang=LANG)],
                    evt_rows, max_rows=top_n,
                )
                out += "<!-- markdownlint-restore -->\n\n"
            else:
                out += t("offpath.ctx_events_none", lang=LANG) + "\n\n"
    else:
        out += t("offpath.ctx_none", lang=LANG) + "\n\n"

    # --- 7.2.2 Scenario B: Pattern-based ---
    out += section_header(4, t("section.07_2b_pattern", lang=LANG))
    out += t("offpath.pattern_intro", lang=LANG) + "\n\n"

    # Build host -> [user, ...] mapping from 11_host_user_program.csv (F2)
    fd11 = files.get("11")
    host_users: dict = {}
    if fd11:
        idx_h11 = _col_index(fd11, "userhost")
        idx_u11 = _col_index(fd11, "dbusername")
        for row in fd11.get("rows", []):
            hst = _row_get(row, idx_h11).strip()
            usr = _row_get(row, idx_u11).strip()
            if hst and usr:
                host_users.setdefault(hst, set()).add(usr)

    idx_host = _col_index(fd12, "userhost")
    idx_logins = _col_index(fd12, "logins")
    idx_users = _col_index(fd12, "distinct_users")
    offpath_rows = []
    for row in fd12.get("rows", []):
        host = _row_get(row, idx_host).strip()
        if not host:
            continue
        if classifier.classify(host) != "OFF-PATH":
            continue
        users = host_users.get(host, set())
        user_list = sorted(users)
        if len(user_list) > 5:
            user_str = ", ".join(user_list[:5]) + f" +{len(user_list)-5}"
        else:
            user_str = ", ".join(user_list) if user_list else "-"
        offpath_rows.append([
            host,
            fmt_int(_row_get(row, idx_logins)),
            fmt_int(_row_get(row, idx_users)),
            user_str,
        ])
    if not offpath_rows:
        out += t("offpath.none", lang=LANG) + "\n\n"
    else:
        out += t("offpath.found", lang=LANG, n=len(offpath_rows)) + "\n\n"
        out += "<!-- markdownlint-capture -->\n"
        out += "<!-- markdownlint-disable MD013 -->\n"
        out += render_table(
            [t("label.host", lang=LANG),
             t("label.logins", lang=LANG),
             t("label.distinct_users", lang=LANG),
             t("label.users", lang=LANG)],
            offpath_rows, max_rows=top_n,
        )
        out += "<!-- markdownlint-restore -->\n\n"

    # --- 7.3 Uncovered Users ---
    sec73, _count = render_section_07_3_uncovered(files.get("21"), top_n)
    out += sec73

    # --- 7.4 Blind-Spot Report ---
    sec74, _bs_count, _bs_action = render_section_07_4_blind_spot(
        files.get("23"), files.get("24"), top_n
    )
    out += sec74
    sec75, _pe_count = render_section_07_5_policy_effectiveness(
        files.get("25"), files.get("26"), top_n
    )
    out += sec75
    sec76, _ns_alarm = render_section_07_6_noise_signatures(
        files.get("27"), top_n
    )
    out += sec76
    return out


def render_section_07_3_uncovered(file_data, top_n):
    """Section 7.3: principals without non-logon policy coverage (21_uncovered_users.csv)."""
    out = section_header(3, t("section.07_3_uncovered", lang=LANG))
    if file_data is None:
        out += t("uncovered.csv_missing", lang=LANG) + "\n\n"
        return out, 0

    out += t("uncovered.intro", lang=LANG) + "\n\n"

    rows = file_data.get("rows", [])
    idx_prin = _col_index(file_data, "principal")
    idx_type = _col_index(file_data, "principal_type")
    idx_allus = _col_index(file_data, "covered_all_users")

    # If any row says covered_all_users=YES, all principals are covered
    if rows and idx_allus >= 0:
        first_allus = _row_get(rows[0], idx_allus).strip().upper()
        if first_allus == "YES":
            out += t("uncovered.all_users_note", lang=LANG) + "\n\n"
            out += t("uncovered.source", lang=LANG) + "\n\n"
            return out, 0

    if not rows:
        out += t("uncovered.none", lang=LANG) + "\n\n"
        out += t("uncovered.source", lang=LANG) + "\n\n"
        return out, 0

    out += t("uncovered.found", lang=LANG, n=len(rows)) + "\n\n"
    idx_d = _col_index(file_data, "covered_direct")
    idx_r = _col_index(file_data, "covered_via_role")
    table_rows = []
    for row in rows[:top_n] if top_n else rows:
        table_rows.append([
            _row_get(row, idx_prin),
            _row_get(row, idx_type),
            _row_get(row, idx_d) if idx_d >= 0 else "-",
            _row_get(row, idx_r) if idx_r >= 0 else "-",
        ])
    out += render_table(
        [t("label.principal", lang=LANG),
         t("label.principal_type", lang=LANG),
         t("label.covered_direct", lang=LANG),
         t("label.covered_role", lang=LANG)],
        table_rows,
    )
    out += "\n"
    out += t("uncovered.depth_note", lang=LANG) + "\n\n"
    out += t("uncovered.source", lang=LANG) + "\n\n"
    return out, len(rows)


# Coverage classes used by the blind-spot roll-up. Kept in this order so
# the matrix always lists the customer side first - that is where findings
# live; the Oracle-maintained side is context.
_BS_STATUS_ORDER = [
    "COVERED_DIRECT",
    "COVERED_VIA_ROLE",
    "COVERED_ALL_USERS",
    "EXCLUDED_EXCEPT",
    "BLIND_SPOT",
]


def _bs_classify(file_data, row):
    """Return (account_class, login_enabled, actionable, status) for one
    blind-spot row.

    sql/23 and sql/24 emit account_class / login_enabled / actionable as
    real columns since v0.2.0 of those queries. Bundles collected before
    that do not have them, so the same rules are re-derived here from
    oracle_maintained + account_status. Both paths must stay identical to
    the SQL - see the header comment in sql/23-blind-spot-pdb.sql.
    """
    status = _row_get(row, _col_index(file_data, "coverage_status")).strip().upper()
    om = _row_get(row, _col_index(file_data, "oracle_maintained")).strip().upper()
    acct = _row_get(row, _col_index(file_data, "account_status")).strip().upper()

    idx_cls = _col_index(file_data, "account_class")
    if idx_cls >= 0:
        cls = _row_get(row, idx_cls).strip().upper()
    else:
        cls = "ORACLE" if om == "Y" else "CUSTOMER"

    idx_le = _col_index(file_data, "login_enabled")
    if idx_le >= 0:
        login = _row_get(row, idx_le).strip().upper()
    else:
        login = "N" if "LOCKED" in acct else "Y"

    idx_act = _col_index(file_data, "actionable")
    if idx_act >= 0:
        act = _row_get(row, idx_act).strip().upper()
    else:
        act = "Y" if (status == "BLIND_SPOT" and cls == "CUSTOMER"
                      and login == "Y") else "N"

    return cls, login, act, status


def render_section_07_4_blind_spot(file_data_pdb, file_data_cdb, top_n):
    """Section 7.4: blind-spot roll-up (23_blind_spot_pdb / 24_blind_spot_cdb).

    Deliberately NOT a row-per-user listing. A database with a few hundred
    accounts produces a few hundred rows, of which typically a handful
    matter; the rest are locked or Oracle-maintained accounts covered by
    ORA_SECURECONFIG. The layout mirrors sql/standalone/blind-spot-*.sql
    one-for-one so the report and an ad-hoc SQL*Plus run agree:

      A  scorecard        - the verdict
      F  container matrix - CDB only, one line per open container
      B  coverage matrix  - account class x login state x coverage status
      C  blind spots      - only the accounts that need a decision

    Returns (markdown, blind_spot_count, actionable_count).
    """
    out = section_header(3, t("section.07_4_blind_spot", lang=LANG))

    # Choose data source: CDB preferred
    file_data = file_data_cdb if file_data_cdb is not None else file_data_pdb
    if file_data is None:
        out += t("blind_spot.csv_missing", lang=LANG) + "\n\n"
        return out, 0, 0

    out += t("blind_spot.intro", lang=LANG) + "\n\n"

    rows = file_data.get("rows", [])
    is_cdb = file_data_cdb is not None

    idx_prin = _col_index(file_data, "principal")
    idx_acct = _col_index(file_data, "account_status")
    idx_ora = _col_index(file_data, "ora_supplied_cover")
    idx_exc_pol = _col_index(file_data, "excepted_policies")
    idx_pdb = _col_index(file_data, "pdb_name") if is_cdb else -1
    idx_con = _col_index(file_data, "con_id") if is_cdb else -1

    # --- single pass: classify and accumulate -------------------------------
    # matrix[(class, login)][status] -> count
    matrix: Dict[Tuple[str, str], Dict[str, int]] = {}
    # containers[(con_id, pdb_name)] -> counters
    containers: Dict[Tuple[str, str], Dict[str, int]] = {}
    classified = []

    total = 0
    cust = 0
    cust_cov = 0
    ora_cnt = 0
    except_cnt = 0
    blind_cnt = 0
    action_cnt = 0

    for row in rows:
        cls, login, act, status = _bs_classify(file_data, row)
        classified.append((row, cls, login, act, status))
        total += 1

        cell = matrix.setdefault((cls, login),
                                 {s: 0 for s in _BS_STATUS_ORDER})
        if status in cell:
            cell[status] += 1

        if cls == "CUSTOMER":
            cust += 1
            if status.startswith("COVERED"):
                cust_cov += 1
        else:
            ora_cnt += 1

        if status == "EXCLUDED_EXCEPT":
            except_cnt += 1
        elif status == "BLIND_SPOT":
            blind_cnt += 1
        if act == "Y":
            action_cnt += 1

        if is_cdb:
            ckey = (_row_get(row, idx_con).strip(),
                    _row_get(row, idx_pdb).strip())
            cc = containers.setdefault(
                ckey, {"users": 0, "covered": 0, "except": 0,
                       "blind": 0, "actionable": 0})
            cc["users"] += 1
            if status.startswith("COVERED"):
                cc["covered"] += 1
            elif status == "EXCLUDED_EXCEPT":
                cc["except"] += 1
            else:
                cc["blind"] += 1
            if act == "Y":
                cc["actionable"] += 1

    pct = "n/a" if cust == 0 else f"{round(cust_cov * 100 / cust)}%"

    # --- A: scorecard ------------------------------------------------------
    out += render_table(
        [t("label.metric", lang=LANG), t("label.value", lang=LANG)],
        [
            [t("blind_spot.sc_users", lang=LANG), fmt_int(total)],
            [t("blind_spot.sc_customer", lang=LANG), fmt_int(cust)],
            [t("blind_spot.sc_oracle", lang=LANG), fmt_int(ora_cnt)],
            [t("blind_spot.sc_covered", lang=LANG),
             f"{fmt_int(cust_cov)} / {fmt_int(cust)} ({pct})"],
            [t("blind_spot.sc_except", lang=LANG), fmt_int(except_cnt)],
            [t("blind_spot.sc_blind", lang=LANG), fmt_int(blind_cnt)],
            [t("blind_spot.sc_actionable", lang=LANG), fmt_int(action_cnt)],
        ],
    )
    out += "\n"

    # --- F: container matrix (CDB only) ------------------------------------
    if is_cdb and containers:
        out += t("blind_spot.container_intro", lang=LANG) + "\n\n"
        crows = []
        for (con_id, pdb_name) in sorted(
                containers, key=lambda k: _to_int(k[0], 0)):
            cc = containers[(con_id, pdb_name)]
            crows.append([
                con_id,
                pdb_name,
                fmt_int(cc["users"]),
                fmt_int(cc["covered"]),
                fmt_int(cc["except"]),
                fmt_int(cc["blind"]),
                fmt_int(cc["actionable"]),
            ])
        out += render_table(
            [
                "CON_ID",
                t("label.pdb_name", lang=LANG),
                t("label.count", lang=LANG),
                t("blind_spot.col_covered", lang=LANG),
                t("blind_spot.col_except", lang=LANG),
                t("blind_spot.col_blind", lang=LANG),
                t("blind_spot.col_actionable", lang=LANG),
            ],
            crows,
        )
        out += "\n" + t("blind_spot.container_note", lang=LANG) + "\n\n"

    # --- B: coverage matrix ------------------------------------------------
    out += t("blind_spot.matrix_intro", lang=LANG) + "\n\n"
    mrows = []
    for cls in ("CUSTOMER", "ORACLE"):
        for login in ("Y", "N"):
            cell = matrix.get((cls, login))
            if not cell:
                continue
            row_total = sum(cell.values())
            mrows.append([
                t(f"blind_spot.class_{cls.lower()}", lang=LANG),
                t("blind_spot.login_yes" if login == "Y"
                  else "blind_spot.login_no", lang=LANG),
                fmt_int(row_total),
                fmt_int(cell["COVERED_DIRECT"]),
                fmt_int(cell["COVERED_VIA_ROLE"]),
                fmt_int(cell["COVERED_ALL_USERS"]),
                fmt_int(cell["EXCLUDED_EXCEPT"]),
                fmt_int(cell["BLIND_SPOT"]),
            ])
    out += render_table(
        [
            t("blind_spot.col_class", lang=LANG),
            t("blind_spot.col_login", lang=LANG),
            t("label.count", lang=LANG),
            "DIRECT",
            "ROLE",
            "ALL_USERS",
            t("blind_spot.col_except", lang=LANG),
            t("blind_spot.col_blind", lang=LANG),
        ],
        mrows,
    )
    out += "\n" + t("blind_spot.matrix_note", lang=LANG) + "\n\n"

    # --- C: blind spots that need a decision ------------------------------
    if blind_cnt == 0:
        out += t("blind_spot.none", lang=LANG) + "\n\n"
    elif action_cnt == 0:
        out += t("blind_spot.none_actionable", lang=LANG,
                 n=blind_cnt) + "\n\n"
    else:
        out += t("blind_spot.found", lang=LANG, n=action_cnt) + "\n\n"
        bs_rows = []
        for (row, cls, login, act, status) in classified:
            if act != "Y":
                continue
            entry = []
            if is_cdb and idx_pdb >= 0:
                entry.append(_row_get(row, idx_pdb))
            entry += [
                _row_get(row, idx_prin),
                _row_get(row, idx_acct) if idx_acct >= 0 else "-",
                _row_get(row, idx_ora) if idx_ora >= 0 else "-",
            ]
            bs_rows.append(entry)

        display_rows = bs_rows[:top_n] if top_n else bs_rows
        headers = []
        if is_cdb:
            headers.append(t("label.pdb_name", lang=LANG))
        headers += [
            t("label.principal", lang=LANG),
            t("label.account_status", lang=LANG),
            t("label.ora_supplied_cover", lang=LANG),
        ]
        out += render_table(headers, display_rows)
        out += "\n"

        # A filter that holds rows back silently is a defect: name the count
        # and the switch that reveals them.
        if len(bs_rows) > len(display_rows):
            out += t("blind_spot.truncated", lang=LANG,
                     n=len(bs_rows) - len(display_rows),
                     shown=len(display_rows)) + "\n\n"

        # --- D: collapse the actionable subset by name pattern ------------
        group_entries = []
        for (row, cls, login, act, status) in classified:
            if act != "Y":
                continue
            group_entries.append((
                _row_get(row, idx_prin),
                _row_get(row, idx_pdb) if (is_cdb and idx_pdb >= 0) else None,
            ))
        out += render_blind_spot_groups(
            group_entries,
            all_names=[_row_get(r, idx_prin) for r in rows],
        )

    # Blind spots that exist but were not listed because they are locked or
    # Oracle-maintained. Always stated, never implied.
    rest = blind_cnt - action_cnt
    if rest > 0:
        out += t("blind_spot.rest_note", lang=LANG, n=rest) + "\n\n"

    # --- EXCLUDED_EXCEPT: grouped by policy, not one row per user ----------
    if except_cnt > 0:
        out += t("blind_spot.except_note", lang=LANG, n=except_cnt) + "\n\n"
        by_policy: Dict[str, List[str]] = {}
        for (row, cls, login, act, status) in classified:
            if status != "EXCLUDED_EXCEPT":
                continue
            pols = (_row_get(row, idx_exc_pol) if idx_exc_pol >= 0 else "-")
            prin = _row_get(row, idx_prin)
            for pol in [x.strip() for x in pols.split(",") if x.strip()]:
                by_policy.setdefault(pol, []).append(prin)

        exc_rows = []
        for pol in sorted(by_policy):
            members = sorted(set(by_policy[pol]))
            shown = ", ".join(members[:8])
            if len(members) > 8:
                shown += t("blind_spot.and_more", lang=LANG,
                           n=len(members) - 8)
            exc_rows.append([pol, fmt_int(len(members)), shown])
        out += render_table(
            [
                t("label.policy", lang=LANG),
                t("label.count", lang=LANG),
                t("label.principal", lang=LANG),
            ],
            exc_rows,
        )
        out += "\n"

    src_key = "blind_spot.source_cdb" if is_cdb else "blind_spot.source_pdb"
    out += t(src_key, lang=LANG) + "\n\n"
    return out, blind_cnt, action_cnt


# tools/anonymize_bundle.py replaces a principal with its own token format,
# "<CATEGORY>_<NNN>" (see the `f"{category}_{idx:03d}"` mapping there), so a
# pseudonymised principal is literally DBUSER_001. Matching that exact format
# is a direct signal from the anonymiser rather than a heuristic - there is no
# ratio or sample-size threshold to get wrong.
_PSEUDO_PRINCIPAL_RE = re.compile(r"^DBUSER_[0-9]{3,}$")


def _looks_pseudonymised(names):
    """True when any principal carries the anonymiser's own pseudonym token.

    A single hit is enough. Name-pattern grouping over pseudonyms is not
    merely useless but actively wrong - every DBUSER_nnn collapses into one
    catch-all DBUSER_* group - and a bogus group needs only `grp_min` members
    to appear. A ratio test fails here: Oracle-maintained schemas are
    whitelisted by the anonymiser and keep their real names, so pseudonyms
    are a minority of the rows even in a fully anonymised bundle.

    False positives (a real account named DBUSER_001) only cost the grouping
    block, which then explains itself - the safe direction.
    """
    for n in names:
        if n and _PSEUDO_PRINCIPAL_RE.match(n.strip().upper()):
            return True
    return False


def _name_pattern(name):
    """Collapse a principal to a name pattern - mirror of name_pattern() in
    sql/standalone/blind-spot-*.sql. Strips a trailing number
    (APP_DEV_01 -> APP_DEV_*). Returns None when the name should stay
    ungrouped, so a conservative pattern never hides a single finding inside
    a group.
    """
    stem = re.sub(r"[0-9]+$", "", name.strip())
    if stem == name.strip() or len(stem) < 4:
        return None
    return stem + "*"


def render_blind_spot_groups(entries, grp_min=3, all_names=None):
    """Block D: collapse actionable blind spots by name pattern.

    `entries` is a list of (principal, container_or_None). Returns Markdown,
    or "" when there is nothing worth grouping. Patterns below `grp_min` are
    folded back into the ungrouped count so the numbers still add up.

    `all_names` is every principal in the source file, used only for the
    pseudonymisation check. It must not be the actionable subset: that subset
    is often smaller than the sample the check needs, while a bogus catch-all
    group needs only `grp_min` members to appear. Detecting on the subset
    therefore fails exactly when it matters.
    """
    if not entries or grp_min <= 0:
        return ""

    names = list(all_names) if all_names else [e[0] for e in entries]
    if _looks_pseudonymised(names):
        # Say so rather than printing a meaningless single group.
        return t("blind_spot.groups_pseudonymised", lang=LANG) + "\n\n"

    groups: Dict[str, Dict[str, object]] = {}
    ungrouped = 0
    for principal, container in entries:
        pat = _name_pattern(principal)
        if pat is None:
            ungrouped += 1
            continue
        g = groups.setdefault(
            pat, {"n": 0, "example": principal, "containers": set()})
        g["n"] = int(g["n"]) + 1
        if container:
            g["containers"].add(container)

    real = {k: v for k, v in groups.items() if int(v["n"]) >= grp_min}
    ungrouped += sum(int(v["n"]) for k, v in groups.items() if k not in real)
    if not real:
        return ""

    has_containers = any(v["containers"] for v in real.values())
    rows = []
    for pat in sorted(real):
        g = real[pat]
        row = [pat, fmt_int(g["n"])]
        if has_containers:
            row.append(fmt_int(len(g["containers"])))
        row.append(str(g["example"]))
        rows.append(row)
    if ungrouped:
        row = [t("blind_spot.ungrouped", lang=LANG), fmt_int(ungrouped)]
        if has_containers:
            row.append("-")
        row.append("-")
        rows.append(row)

    headers = [t("blind_spot.col_pattern", lang=LANG),
               t("blind_spot.col_members", lang=LANG)]
    if has_containers:
        headers.append(t("blind_spot.col_pdbs", lang=LANG))
    headers.append(t("blind_spot.col_example", lang=LANG))

    out = t("blind_spot.groups_intro", lang=LANG, n=grp_min) + "\n\n"
    out += render_table(headers, rows)
    out += "\n" + t("blind_spot.groups_note", lang=LANG) + "\n\n"
    return out


# Verdicts from sql/25 / sql/26 that mean "this enablement reaches nobody".
_PE_FINDINGS = ("ENTITY_MISSING", "ROLE_NO_GRANTEES", "NO_USERS")


def render_section_07_5_policy_effectiveness(fd_pdb, fd_cdb, top_n,
                                             customer_only=True):
    """Section 7.5: policy effectiveness (25_policy_effectiveness /
    26_policy_effectiveness_cdb).

    The reverse view of 7.4. Section 7.4 walks users and reports the ones
    nobody covers; this one walks policy enablements and reports the ones
    that reach nobody. A policy naming a dropped user, or a role without
    grantees, is correct-looking in AUDIT_UNIFIED_ENABLED_POLICIES and audits
    nothing - 7.4 cannot surface that, because a policy contributing no
    coverage is indistinguishable from a policy that was never meant to.

    Returns (markdown, finding_count).
    """
    out = section_header(3, t("section.07_5_policy_eff", lang=LANG))

    file_data = fd_cdb if fd_cdb is not None else fd_pdb
    if file_data is None:
        out += t("policy_eff.csv_missing", lang=LANG) + "\n\n"
        return out, 0

    is_cdb = fd_cdb is not None
    out += t("policy_eff.intro", lang=LANG) + "\n\n"

    idx_pol = _col_index(file_data, "policy_name")
    idx_ora = _col_index(file_data, "oracle_supplied")
    idx_opt = _col_index(file_data, "enabled_option")
    idx_ent = _col_index(file_data, "entity_name")
    idx_typ = _col_index(file_data, "entity_type")
    idx_usr = _col_index(file_data, "users_covered")
    idx_ver = _col_index(file_data, "verdict")
    idx_pdb = _col_index(file_data, "pdb_name") if is_cdb else -1

    counts: Dict[str, int] = {}
    findings = []
    total = 0
    for row in file_data.get("rows", []):
        ora = _row_get(row, idx_ora).strip().upper()
        if customer_only and ora == "YES":
            continue
        total += 1
        verdict = _row_get(row, idx_ver).strip().upper()
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict in _PE_FINDINGS:
            entry = []
            if is_cdb and idx_pdb >= 0:
                entry.append(_row_get(row, idx_pdb))
            entry += [
                _row_get(row, idx_pol),
                _row_get(row, idx_opt),
                _row_get(row, idx_ent),
                _row_get(row, idx_typ),
                _row_get(row, idx_ver),
            ]
            findings.append(entry)

    # Verdict summary - small by construction, policies are two-digit.
    order = ["ENTITY_MISSING", "ROLE_NO_GRANTEES", "NO_USERS",
             "EXCLUSION_DEAD", "EXCLUSION", "ALL_USERS", "OK"]
    srows = [[v.replace("_", " ").title(), fmt_int(counts[v])]
             for v in order if counts.get(v)]
    for v in sorted(k for k in counts if k not in order):
        srows.append([v.replace("_", " ").title(), fmt_int(counts[v])])
    out += render_table(
        [t("policy_eff.col_verdict", lang=LANG), t("label.count", lang=LANG)],
        srows,
    )
    out += "\n"

    if not findings:
        out += t("policy_eff.none", lang=LANG, n=total) + "\n\n"
    else:
        out += t("policy_eff.found", lang=LANG,
                 n=len(findings), total=total) + "\n\n"
        display = findings[:top_n] if top_n else findings
        headers = []
        if is_cdb:
            headers.append(t("label.pdb_name", lang=LANG))
        headers += [
            t("label.policy", lang=LANG),
            t("policy_eff.col_option", lang=LANG),
            t("policy_eff.col_entity", lang=LANG),
            t("policy_eff.col_entity_type", lang=LANG),
            t("policy_eff.col_verdict", lang=LANG),
        ]
        out += render_table(headers, display)
        out += "\n"
        if len(findings) > len(display):
            out += t("policy_eff.truncated", lang=LANG,
                     n=len(findings) - len(display)) + "\n\n"
        out += t("policy_eff.verdict_legend", lang=LANG) + "\n\n"

    if counts.get("EXCLUSION_DEAD"):
        out += t("policy_eff.exclusion_dead_note", lang=LANG,
                 n=counts["EXCLUSION_DEAD"]) + "\n\n"

    src = "policy_eff.source_cdb" if is_cdb else "policy_eff.source_pdb"
    out += t(src, lang=LANG) + "\n\n"
    return out, len(findings)


# Rule order for section 7.6: the alarm first, then the never-filter list,
# then the filterable signatures.
_NOISE_RULE_ORDER = ("N2-ALARM", "NEVER", "N1", "N2", "N3")


def render_section_07_6_noise_signatures(file_data, top_n):
    """Section 7.6: noise signatures N1-N3 (27_noise_signatures).

    The query counts what a report-side filter would hide - it never
    removes anything from the other sections. Records matching N1-N3 with
    RETURN_CODE = 0 are "filterable"; failed statements with the same
    signature stay visible. N2-ALARM (Oracle Text internals in a schema
    without a CTXSYS index) is a finding, NEVER rows are on the
    never-filter list and must not be hidden by any filter.

    Returns (markdown, alarm_count) - alarm_count is the number of
    N2-ALARM events.
    """
    out = section_header(3, t("section.07_6_noise_sig", lang=LANG))
    if file_data is None:
        out += t("noise_sig.csv_missing", lang=LANG) + "\n\n"
        return out, 0

    out += t("noise_sig.intro", lang=LANG) + "\n\n"

    idx_rule = _col_index(file_data, "rule")
    idx_sch = _col_index(file_data, "object_schema")
    idx_act = _col_index(file_data, "action_name")
    idx_rc = _col_index(file_data, "return_code")
    idx_flt = _col_index(file_data, "filterable")
    idx_evt = _col_index(file_data, "events")
    idx_obj = _col_index(file_data, "distinct_objects")
    idx_first = _col_index(file_data, "first_seen")
    idx_last = _col_index(file_data, "last_seen")

    events: Dict[str, int] = {}
    filterable: Dict[str, int] = {}
    detail = []
    for row in file_data.get("rows", []):
        rule = _row_get(row, idx_rule).strip().upper()
        if not rule:
            continue
        n = _to_int(_row_get(row, idx_evt))
        events[rule] = events.get(rule, 0) + n
        if _row_get(row, idx_flt).strip().upper() == "YES":
            filterable[rule] = filterable.get(rule, 0) + n
        entry = [
            rule,
            _row_get(row, idx_sch),
            _row_get(row, idx_act),
            _row_get(row, idx_rc),
            _row_get(row, idx_flt),
            fmt_int(n),
            _row_get(row, idx_obj),
            _row_get(row, idx_first),
            _row_get(row, idx_last),
        ]
        detail.append(entry)

    if not events:
        out += t("noise_sig.none", lang=LANG) + "\n\n"
        out += t("noise_sig.source", lang=LANG) + "\n\n"
        return out, 0

    alarm_events = events.get("N2-ALARM", 0)
    if alarm_events:
        out += t("noise_sig.alarm", lang=LANG, n=fmt_int(alarm_events)) + "\n\n"

    rules = [r for r in _NOISE_RULE_ORDER if r in events]
    rules += sorted(r for r in events if r not in _NOISE_RULE_ORDER)
    srows = [[r, fmt_int(events[r]), fmt_int(filterable.get(r, 0))]
             for r in rules]
    out += render_table(
        [t("noise_sig.col_rule", lang=LANG),
         t("noise_sig.col_events", lang=LANG),
         t("noise_sig.col_filterable", lang=LANG)],
        srows,
    )
    out += "\n"

    display = detail[:top_n] if top_n else detail
    out += "<!-- markdownlint-capture -->\n"
    out += "<!-- markdownlint-disable MD013 -->\n"
    out += render_table(
        [t("noise_sig.col_rule", lang=LANG),
         t("noise_sig.col_schema", lang=LANG),
         t("label.action", lang=LANG),
         t("noise_sig.col_rc", lang=LANG),
         t("noise_sig.col_filterable_flag", lang=LANG),
         t("noise_sig.col_events", lang=LANG),
         t("noise_sig.col_objects", lang=LANG),
         t("noise_sig.col_first", lang=LANG),
         t("noise_sig.col_last", lang=LANG)],
        display,
    )
    out += "<!-- markdownlint-restore -->\n\n"
    if len(detail) > len(display):
        out += t("noise_sig.truncated", lang=LANG,
                 n=len(detail) - len(display)) + "\n\n"
    out += t("noise_sig.legend", lang=LANG) + "\n\n"
    out += t("noise_sig.source", lang=LANG) + "\n\n"
    return out, alarm_events


def render_section_11_policy_ddl(policy_ddl_map, top_n=None):
    """Section 11: custom audit policy DDL definitions (16_policy_ddl.csv)."""
    out = section_header(2, t("section.11_policy_ddl", lang=LANG))
    if not policy_ddl_map:
        out += t("policy_ddl.none", lang=LANG) + "\n\n"
        return out

    out += t("policy_ddl.section_intro", lang=LANG) + "\n\n"

    oracle_prefixes = ("ORA$", "ORA_", "UNIFIED_AUDIT_")
    custom_policies = [
        (name, ddl)
        for name, ddl in sorted(policy_ddl_map.items())
        if not any(name.upper().startswith(p) for p in oracle_prefixes)
    ]

    if not custom_policies:
        out += t("policy_ddl.none", lang=LANG) + "\n\n"
        return out

    shown = custom_policies[:top_n] if top_n else custom_policies
    for name, ddl in shown:
        out += section_header(4, name)
        out += "```sql\n"
        out += ddl.strip() + "\n"
        out += "```\n\n"

    out += t("policy_ddl.source", lang=LANG) + "\n\n"
    return out


def render_section_08_tuning(file_data, top_n, policy_ddl_map):
    """Section 8 (noise candidates) + Section 8.1 (DDL-grounded WHEN-
    clause tuning suggestions).

    `policy_ddl_map` comes from load_policy_ddl(bundle_dir) and contains
    {policy_name: DBMS_METADATA.GET_DDL output}. If empty, the per-
    candidate sub-sections emit a "DDL unavailable" note instead of
    fabricating DDL.
    """
    out = section_header(2, t("section.08_tuning", lang=LANG))
    if file_data is None:
        out += t("tuning.csv_missing", lang=LANG) + "\n\n"
        return out
    rows = file_data.get("rows", [])
    if not rows:
        out += t("tuning.no_candidates", lang=LANG) + "\n\n"
        return out

    out += t("tuning.intro", lang=LANG) + "\n\n"
    out += render_table(file_data["headers"], rows, max_rows=top_n)
    out += "\n"

    out += section_header(3, t("section.08_1_when_clauses", lang=LANG))
    headers = file_data["headers"]
    candidate_count = min(len(rows), 5)
    for i, row in enumerate(rows[:candidate_count], start=1):
        result = when_clause_for(row, headers, policy_ddl_map)
        out += f"#### {t('tuning.candidate_header', lang=LANG, n=i)}\n\n"

        # Observed combination from the noise-candidate row.
        out += f"**{t('tuning.observed_combo', lang=LANG)}**:\n\n"
        for label, value in result["recap"]:
            out += f"- `{label}`: `{value}`\n"
        out += "\n"

        # Current DDL (from DBMS_METADATA) + existing WHEN clause.
        if result["current_ddl"]:
            out += f"**{t('tuning.current_ddl_label', lang=LANG)}**:\n\n"
            out += "```sql\n"
            out += result["current_ddl"]
            if not result["current_ddl"].endswith("\n"):
                out += "\n"
            out += "```\n\n"
            if result["existing_when"]:
                out += f"**{t('tuning.existing_when', lang=LANG)}**:\n\n"
                out += "```text\n"
                out += result["existing_when"] + "\n"
                out += "```\n\n"
            else:
                out += (
                    f"**{t('tuning.existing_when', lang=LANG)}**: "
                    f"{t('tuning.no_existing_when', lang=LANG)}\n\n"
                )
        else:
            out += t("note.policy_ddl_unavailable", lang=LANG) + "\n\n"

        # Suggested condition expressions + ALTER ... CONDITION statement
        # (ai-analysis-rules.md Section 4).
        for v, suggestion in enumerate(result["suggestions"], start=1):
            out += (
                f"##### {t('tuning.suggestion_header', lang=LANG, n=i, v=v, label=suggestion['label'])}\n\n"
            )
            out += suggestion["rationale"] + "\n\n"
            if suggestion["condition_expr"]:
                out += "```sql\n"
                out += suggestion["condition_expr"] + "\n"
                out += "```\n\n"
                out += f"**{t('tuning.alter_label', lang=LANG)}**:\n\n"
                out += "```sql\n"
                out += suggestion["alter_stmt"] + "\n"
                out += "```\n\n"
                out += (
                    f"**{t('tuning.apply_instructions', lang=LANG)}**: "
                    f"{t('tuning.apply_template', lang=LANG, policy=result['policy_name'])}\n\n"
                )
                if not result["eval_opt_known"]:
                    out += t("tuning.eval_unknown", lang=LANG) + "\n\n"
    out += t("note.tuning_disclaimer", lang=LANG) + "\n\n"
    return out


def render_appendix(bundle, top_n):
    out = section_header(2, t("section.appendix", lang=LANG))
    out += section_header(3, t("section.appendix_manifest", lang=LANG))
    manifest = bundle.get("_manifest", {})
    out += "```json\n"
    out += json.dumps(manifest, indent=2, ensure_ascii=False)
    out += "\n```\n\n"
    for qid in ("03", "04", "05"):
        fd = bundle["_files"].get(qid)
        if fd is None:
            continue
        out += section_header(3, t("section.appendix_full_data", lang=LANG,
                                   name=QUERY_FILES[qid]))
        out += render_table(fd["headers"], fd["rows"])
        out += "\n"
    return out


# ---------------------------------------------------------------------------
# Top-level renderer
# ---------------------------------------------------------------------------

def render_section_09_cis_coverage(file_data, inv_data=None):
    """Section 9 - CIS Benchmark 5.1-5.5 coverage per-control PASS/WARN/FAIL table.

    Reads 17_cis_coverage.csv (v1.3+ format). Each row represents one CIS
    control (5.1-5.5). Coverage is determined by comparing actual policy
    actions against CIS requirements - NOT by checking for specific policy
    names. Verdicts: PASS (custom policy with full unconditional coverage),
    PARTIAL (custom policy exists but is conditional or user-scoped),
    FAIL (no custom policy covers the control at all).
    Oracle-supplied policies are shown separately for information.
    """
    out = section_header(2, t("section.09_cis_coverage", lang=LANG))
    if file_data is None:
        out += t("note.csv_missing_cis", lang=LANG) + "\n\n"
        return out

    rows = file_data.get("rows", [])
    if not rows:
        out += t("note.cis_no_data", lang=LANG) + "\n\n"
        return out

    idx_control = _col_index(file_data, "cis_control")
    idx_label = _col_index(file_data, "cis_label")
    idx_title = _col_index(file_data, "cis_title")
    idx_verdict = _col_index(file_data, "verdict")
    idx_custom = _col_index(file_data, "custom_policies")
    idx_oracle = _col_index(file_data, "oracle_policies")

    def _label(row):
        # sql/17 >= 1.11.0 delivers the label from the DB version; older
        # bundles only carry the flat key - map it from 01_config.
        label = _row_get(row, idx_label).strip() if idx_label >= 0 else ""
        return label or cis_label(_row_get(row, idx_control))

    # Support both old format (policy_name column) and new format (custom_policies).
    # Old format: idx_custom == -1; fall back to legacy rendering.
    if idx_custom < 0:
        # Legacy fallback: reuse old rendering path with available columns.
        idx_policy = _col_index(file_data, "policy_name")
        idx_exists = _col_index(file_data, "policy_exists")
        idx_enabled = _col_index(file_data, "policy_enabled")
        fail_count = sum(1 for r in rows if _row_get(r, idx_verdict).upper() == "FAIL")
        if fail_count:
            out += t("cis.fail_count", lang=LANG,
                     n=fail_count, total=len(rows)) + "\n\n"
        table_rows = []
        for r in rows:
            v = _row_get(r, idx_verdict).upper()
            vm = {"PASS": "PASS", "WARN": "**WARN**", "FAIL": "**FAIL**"}.get(v, v)
            table_rows.append([
                _label(r), _row_get(r, idx_title),
                _row_get(r, idx_policy) if idx_policy >= 0 else "",
                _row_get(r, idx_exists) if idx_exists >= 0 else "",
                _row_get(r, idx_enabled) if idx_enabled >= 0 else "",
                vm,
            ])
        out += render_table(
            [t("label.cis_control", lang=LANG), t("label.cis_title", lang=LANG),
             t("label.cis_policy", lang=LANG), t("label.cis_exists", lang=LANG),
             t("label.cis_enabled", lang=LANG), t("label.cis_verdict", lang=LANG)],
            table_rows,
        )
        out += "\n" + t("cis.source", lang=LANG) + "\n\n"
        return out

    fail_count = sum(1 for r in rows if _row_get(r, idx_verdict).upper() == "FAIL")
    partial_count = sum(1 for r in rows if _row_get(r, idx_verdict).upper() == "PARTIAL")
    pass_count = sum(1 for r in rows if _row_get(r, idx_verdict).upper() == "PASS")

    if fail_count:
        out += t("cis.fail_count", lang=LANG,
                 n=fail_count, total=len(rows)) + "\n\n"
    if partial_count:
        out += t("cis.partial_count", lang=LANG, n=partial_count) + "\n\n"
    if pass_count == len(rows):
        out += t("cis.all_pass", lang=LANG, cis_range=cis_range()) + "\n\n"

    table_rows = []
    for r in rows:
        verdict = _row_get(r, idx_verdict).upper()
        verdict_marker = {
            "PASS":    "PASS",
            "PARTIAL": "**PARTIAL**",
            "FAIL":    "**FAIL**",
        }.get(verdict, verdict)
        table_rows.append([
            _label(r),
            _row_get(r, idx_title),
            verdict_marker,
            _row_get(r, idx_custom),
            _row_get(r, idx_oracle) if idx_oracle >= 0 else "",
        ])

    out += render_table(
        [t("label.cis_control", lang=LANG), t("label.cis_title", lang=LANG),
         t("label.cis_verdict", lang=LANG),
         t("label.cis_custom", lang=LANG), t("label.cis_oracle", lang=LANG)],
        table_rows,
    )
    out += "\n" + t("cis.coverage_note", lang=LANG) + "\n"
    out += t("cis.source", lang=LANG) + "\n\n"
    # G-08: 26ai-specific DDL actions note
    out += t("cis.26ai_ddl_note", lang=LANG, cis_ddl=cis_label("5.1")) + "\n\n"

    # ----------------------------------------------------------------
    # Detail table: policies from inventory that cover CIS requirements
    # Cross-referenced from inv_data (03_policy_inventory).
    # Never truncated.
    # ----------------------------------------------------------------
    if inv_data is not None:
        out += section_header(3, t("section.09_detail", lang=LANG))
        out += t("cis.detail_intro", lang=LANG) + "\n\n"

        # Build policy -> set of CIS controls mapping from 17 data
        policy_to_cis: Dict[str, List[str]] = {}
        for r in rows:
            ctrl = _label(r)
            for col_idx in (idx_custom, idx_oracle):
                if col_idx >= 0:
                    for pol in _parse_policy_names(_row_get(r, col_idx)):
                        policy_to_cis.setdefault(pol, [])
                        if ctrl not in policy_to_cis[pol]:
                            policy_to_cis[pol].append(ctrl)

        if not policy_to_cis:
            out += t("note.no_data", lang=LANG) + "\n\n"
        else:
            deduped = _dedup_policy_rows(inv_data,
                                         filter_policies=set(policy_to_cis))
            inv_idx_ora = _col_index(inv_data, "oracle_supplied")
            inv_idx_opt = _col_index(inv_data, "enabled_option")
            inv_idx_ent = _col_index(inv_data, "entity_name")
            inv_idx_etype = _col_index(inv_data, "entity_type")
            inv_idx_suc = _col_index(inv_data, "success")
            inv_idx_fal = _col_index(inv_data, "failure")
            detail_rows = []
            for (pol, ent, etype, opt), r in deduped:
                cis_str = ", ".join(sorted(policy_to_cis.get(pol, [])))
                detail_rows.append([
                    cis_str,
                    pol,
                    _row_get(r, inv_idx_ora),
                    opt or "-",
                    ent or "-",
                    etype or "-",
                    _row_get(r, inv_idx_suc),
                    _row_get(r, inv_idx_fal),
                ])
            out += render_table(
                [t("label.cis_controls", lang=LANG),
                 t("label.policy", lang=LANG), t("label.ora", lang=LANG),
                 t("label.policy_option", lang=LANG),
                 t("label.entity", lang=LANG), t("label.entity_type", lang=LANG),
                 t("label.success_short", lang=LANG),
                 t("label.failure_short", lang=LANG)],
                detail_rows,
            )
            out += "\n"

    return out


def render_section_10_audit_roles(file_data):
    """Section 10 - AUDIT_ADMIN / AUDIT_VIEWER membership and risk flags.

    Reads 18_audit_roles.csv. Highlights WARN and REVIEW grantees prominently.
    SYS and STANDARD entries are listed without special emphasis.
    """
    out = section_header(2, t("section.10_audit_roles", lang=LANG))
    if file_data is None:
        out += t("note.csv_missing_roles", lang=LANG) + "\n\n"
        return out

    rows = file_data.get("rows", [])
    if not rows:
        out += t("note.roles_no_data", lang=LANG) + "\n\n"
        return out

    idx_role = _col_index(file_data, "target_role")
    idx_grantee = _col_index(file_data, "grantee")
    idx_gtype = _col_index(file_data, "grantee_type")
    idx_path = _col_index(file_data, "grant_path")
    idx_admin = _col_index(file_data, "admin_option")
    idx_flag = _col_index(file_data, "risk_flag")

    review_rows = [
        r for r in rows
        if _row_get(r, idx_flag).upper() in {"WARN", "REVIEW"}
    ]
    if review_rows:
        out += t("roles.review_count", lang=LANG, n=len(review_rows)) + "\n\n"

    table_rows = []
    for r in rows:
        flag = _row_get(r, idx_flag).upper()
        flag_marker = {
            "WARN": "**WARN**",
            "REVIEW": "**REVIEW**",
        }.get(flag, flag)
        table_rows.append([
            _row_get(r, idx_role),
            _row_get(r, idx_grantee),
            _row_get(r, idx_gtype),
            _row_get(r, idx_path),
            _row_get(r, idx_admin),
            flag_marker,
        ])

    out += render_table(
        [t("label.role_target", lang=LANG), t("label.role_grantee", lang=LANG),
         t("label.role_type", lang=LANG), t("label.role_path", lang=LANG),
         t("label.role_admin", lang=LANG), t("label.role_flag", lang=LANG)],
        table_rows,
    )
    out += "\n" + t("roles.source", lang=LANG) + "\n\n"
    return out


def render_report(bundle, classifier, top_n, include_appendix,
                  policy_ddl_map=None):
    files = bundle["_files"]
    if policy_ddl_map is None:
        policy_ddl_map = {}
    global CIS_NUMBERING
    numbering = detect_cis_numbering(files.get("01"))
    if numbering is None:
        print("WARN: DB version not found in 01_config - CIS labels use the "
              "23ai/26ai numbering (5.1-5.5)", file=sys.stderr)
        numbering = CIS_NUMBERING_FLAT
    CIS_NUMBERING = numbering
    out = "<!-- markdownlint-disable MD013 MD033 MD060 -->\n"
    out += render_executive_summary(bundle, classifier, top_n)
    out += render_section_01_config(files.get("01"))
    out += render_section_02_storage(files.get("02"))
    out += render_section_03_policy_inventory(
        files.get("03"), top_n, include_appendix,
    )
    out += render_section_04_07_volumes(files, top_n)
    out += render_section_05_connect_profile(files, classifier, top_n)
    out += render_section_06_privileged(
        files.get("14"), top_n,
        crit_pkg_data=files.get("22"),
        inv_data=files.get("03"),
    )
    out += render_section_07_security_signals(files, classifier, top_n)
    out += render_section_08_tuning(files.get("15"), top_n, policy_ddl_map)
    out += render_section_09_cis_coverage(files.get("17"), inv_data=files.get("03"))
    out += render_section_10_audit_roles(files.get("18"))
    out += render_section_11_policy_ddl(policy_ddl_map, top_n)
    if include_appendix:
        out += render_appendix(bundle, top_n)
    out += "---\n\n"
    out += (
        f"_Generiert von `audit_report.py` v{TOOL_VERSION} - "
        f"Bundle: `{bundle['_path']}`_\n"
    )
    return out


# ---------------------------------------------------------------------------
# AI analysis
# ---------------------------------------------------------------------------

def _claude_cli_available() -> bool:
    """Return True if the claude CLI (Claude Code) is installed and reachable."""
    import subprocess
    try:
        subprocess.run(
            ["claude", "--version"],
            capture_output=True, check=True, timeout=10,
        )
        return True
    except (FileNotFoundError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired):
        return False


def _get_api_key(op_path: str) -> str:
    """Return Anthropic API key, or '' if none found (triggers CLI fallback).

    Priority: ANTHROPIC_API_KEY env var > op read > '' (no key).
    Raises RuntimeError only for hard failures (op CLI missing, op read error).
    """
    import os
    import subprocess
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key:
        return key
    if not op_path:
        return ""
    try:
        result = subprocess.run(
            ["op", "read", op_path],
            capture_output=True, text=True, check=True,
        )
        return result.stdout.strip()
    except FileNotFoundError:
        raise RuntimeError(
            "'op' CLI not found. Install 1Password CLI or set ANTHROPIC_API_KEY."
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"op read failed ({op_path}): {exc.stderr.strip()}"
        )


def _generate_via_sdk(
    user_prompt: str,
    model: str,
    api_key: str,
    lang: str = "de",
) -> str:
    """Generate findings via the Anthropic Python SDK."""
    try:
        import anthropic
    except ImportError:
        raise RuntimeError(
            "'anthropic' package not installed. Run: pip install anthropic"
        )
    sys_prompt = AI_SYSTEM_PROMPTS.get(lang, AI_SYSTEM_PROMPTS["de"])
    client = anthropic.Anthropic(api_key=api_key)
    message = client.messages.create(
        model=model,
        max_tokens=4096,
        system=sys_prompt,
        messages=[{"role": "user", "content": user_prompt}],
    )
    return message.content[0].text


def _generate_via_cli(user_prompt: str, model: str, lang: str = "de") -> str:
    """Generate findings via the claude CLI (Claude Code, uses claude.ai auth).

    Passes the prompt via stdin (input=) to avoid OS argument-length limits.
    stderr is discarded to prevent the stdout/stderr communicate() deadlock
    that occurs when capture_output=True and claude writes progress to stderr.
    Timeout is 600 s to allow for slow API responses on large reports.
    """
    import subprocess
    sys_prompt = AI_SYSTEM_PROMPTS.get(lang, AI_SYSTEM_PROMPTS["de"])
    combined = f"{sys_prompt}\n\n---\n\n{user_prompt}"
    try:
        result = subprocess.run(
            ["claude", "--output-format", "text", "--model", model],
            input=combined,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True, check=True, timeout=600,
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        raise RuntimeError("claude CLI timed out after 600 s")
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"claude CLI failed (exit {exc.returncode})")


def _generate_ai_findings(
    report_text: str,
    model: str,
    api_key: str,
    customer_prefix: str,
    lang: str = "de",
    fp_context: str = "",
) -> str:
    """Call Claude and return findings text.

    Backend selection:
      api_key set  -> Anthropic Python SDK
      api_key ''   -> claude CLI (Claude Code, claude.ai authentication)
      neither      -> RuntimeError with setup instructions
    """
    tmpl = AI_USER_PROMPT_TEMPLATES.get(lang, AI_USER_PROMPT_TEMPLATES["de"])
    user_prompt = tmpl.format(
        customer_prefix=customer_prefix,
        report_text=report_text,
        fp_context=fp_context,
    )
    if api_key:
        return _generate_via_sdk(user_prompt, model, api_key, lang=lang)
    if _claude_cli_available():
        print("[AI] No API key - using claude CLI (Claude Code)...", file=sys.stderr)
        return _generate_via_cli(user_prompt, model, lang=lang)
    raise RuntimeError(
        "No AI backend available. One of:\n"
        "  1. Set ANTHROPIC_API_KEY (console.anthropic.com)\n"
        "  2. Pass --ai-op-path op://Vault/Item/field (1Password)\n"
        "  3. Install Claude Code CLI (uses claude.ai subscription)"
    )


def _run_ai_analysis(
    args,
    bundle_dir: Path,
    report_path: Path,
    report_text: str,
    bundle: dict = None,
    policy_ddl_map: dict = None,
    fp_patterns: list = None,
) -> int:
    """Append AI findings + FP section to the report and write standalone audit_ai_findings.md."""
    from datetime import datetime, timezone

    # FP detection: run before AI call so context can be injected into prompt
    fp_candidates = []
    fp_section = ""
    if bundle is not None:
        active_fp_patterns = fp_patterns if fp_patterns is not None else load_fp_patterns(
            getattr(args, "fp_patterns", None)
        )
        if active_fp_patterns:
            fp_candidates = detect_false_positives(
                bundle, active_fp_patterns, policy_ddl_map=policy_ddl_map
            )
            if fp_candidates:
                print(
                    f"[FP] {len(fp_candidates)} false positive candidate(s) detected",
                    file=sys.stderr,
                )
        fp_section = render_fp_section(fp_candidates, lang=LANG)

    fp_context = render_fp_context_for_ai(fp_candidates, lang=LANG)

    print(f"[AI] Generating findings (model: {args.ai_model})...", file=sys.stderr)
    try:
        api_key = _get_api_key(args.ai_op_path)
        ai_text = _generate_ai_findings(
            report_text, args.ai_model, api_key, args.customer_prefix,
            lang=LANG, fp_context=fp_context,
        )
    except RuntimeError as exc:
        print(f"ERROR (AI): {exc}", file=sys.stderr)
        return 3

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Count AI findings lines starting with "##" as a rough finding count
    finding_count = sum(1 for ln in ai_text.splitlines() if ln.startswith("## "))

    # F3: language-aware section header
    ai_section = (
        f"\n## {t('ai.section_title', lang=LANG)}\n\n"
        + t("ai.generated_line", lang=LANG, ts=ts, model=args.ai_model) + "\n"
        + t("ai.disclaimer", lang=LANG) + "\n\n"
        + ai_text + "\n"
        + fp_section
    )

    # F4: replace sentinel in already-written report with actual finding summary
    ai_status = t("metric.ai_done", lang=LANG, n=finding_count)
    report_text_updated = report_path.read_text(encoding="utf-8").replace(
        _AI_STATUS_SENTINEL, ai_status
    )
    report_path.write_text(report_text_updated + ai_section, encoding="utf-8")
    print(f"Appended AI findings    -> {report_path}")

    standalone_path = bundle_dir / "audit_ai_findings.md"
    gen_label = t("ai.standalone_generated", lang=LANG)
    mod_label = t("ai.standalone_model", lang=LANG)
    sid_label = t("ai.standalone_dbsid", lang=LANG)
    standalone_title = t("ai.standalone_title", lang=LANG)
    standalone = (
        "<!-- markdownlint-disable MD013 MD033 MD060 -->\n"
        + standalone_title + "\n\n"
        f"| {gen_label} | `{ts}` |\n"
        f"|------|------|\n"
        f"| {mod_label} | `{args.ai_model}` |\n"
        f"| {sid_label} | `{bundle_dir.name}` |\n\n"
        + t("ai.disclaimer", lang=LANG) + "\n\n"
        + ai_text + "\n\n"
        + fp_section
        + "---\n\n"
        + t("ai.footer", lang=LANG, version=TOOL_VERSION) + "\n"
    )
    standalone_path.write_text(standalone, encoding="utf-8")
    print(f"Wrote standalone findings -> {standalone_path}")
    if fp_candidates:
        print(t("ai.fp_section_note", lang=LANG, n=len(fp_candidates)))
    return 0


# ---------------------------------------------------------------------------
# Export-prompt helper (R4)
# ---------------------------------------------------------------------------

_EXPORT_PROMPT_HEADER = """\
# ora-db-audit - AI Analysis Prompt Export
# ==========================================
# Paste the content below this header into any LLM chat interface to get
# an AI-powered audit analysis. Provider-specific instructions:
#
#   claude.ai  : paste as-is into the chat input
#   ChatGPT    : paste as-is (GPT-4/o1 supports long inputs)
#   Gemini     : paste as-is into Gemini Advanced
#   API callers: use AI_SYSTEM_PROMPT as the system prompt and the rest as
#                the user message (see audit_report.py AI_SYSTEM_PROMPT)
#
# Note: no API key or Claude Code CLI is required to use this file.
# ==========================================

"""


def _write_export_prompt(
    report_text: str,
    customer_prefix: str,
    dest: Path,
    lang: str = "de",
    fp_context: str = "",
) -> None:
    """Build the full AI user prompt and write it to dest.

    The exported file is self-contained: it includes both the system-level
    context (inlined as a plain-text block) and the user prompt with the
    full report embedded. This makes it paste-ready for any LLM chat UI.
    The prompt language matches the report language (lang parameter).
    """
    sys_prompt = AI_SYSTEM_PROMPTS.get(lang, AI_SYSTEM_PROMPTS["de"])
    tmpl = AI_USER_PROMPT_TEMPLATES.get(lang, AI_USER_PROMPT_TEMPLATES["de"])
    user_prompt = tmpl.format(
        customer_prefix=customer_prefix,
        fp_context=fp_context,
        report_text=report_text,
    )
    if lang == "en":
        section_header = "## Context / System Prompt\n\n"
        task_header = "## Analysis Task (User Prompt)\n\n"
    else:
        section_header = "## Kontext / System-Prompt\n\n"
        task_header = "## Analyse-Auftrag (User-Prompt)\n\n"
    content = (
        _EXPORT_PROMPT_HEADER
        + section_header
        + sys_prompt
        + "\n\n---\n\n"
        + task_header
        + user_prompt
    )
    dest.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="audit_report.py",
        description=(
            "Render a Markdown audit-trail analysis report from a "
            "(raw or anonymised) ora-db-audit bundle directory."
        ),
        epilog=(
            "Use --patterns config.json with the keys "
            "'app_host_patterns', 'infra_host_patterns', "
            "'dba_host_patterns' for deployment-specific host "
            "classification.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("bundle", type=Path,
                   help="Path to the ora-db-audit bundle directory.")
    p.add_argument("--output", "-o", type=Path,
                   help="Output Markdown file (default: "
                        "<bundle>/audit_report.md).")
    p.add_argument("--patterns", type=Path,
                   help="JSON file with host-pattern lists "
                        "(default: built-in community / customer-configurable set).")
    p.add_argument("--fp-patterns", type=Path, dest="fp_patterns",
                   metavar="FILE",
                   help="JSON file with false-positive pattern definitions "
                        "(default: tools/fp_patterns.json next to this script). "
                        "Use to add custom FP patterns or override built-in ones.")
    p.add_argument("--top-n", type=int, default=None,
                   metavar="N",
                   help="Row cap per table in the report. "
                        "Default: reads top_n from bundle manifest. "
                        "Use 0 for unlimited (show all rows).")
    p.add_argument("--customer-prefix", default=DEFAULT_CUSTOMER_PREFIX,
                   help=f"Customer prefix for narrative passages "
                        f"(default: {DEFAULT_CUSTOMER_PREFIX!r} - empty).")
    p.add_argument("--lang", default=DEFAULT_LANGUAGE,
                   choices=list(SUPPORTED_LANGUAGES),
                   help=f"Report language (default: {DEFAULT_LANGUAGE}). "
                        f"v1.0.0 ships German-only; additional languages "
                        f"land in v1.1+ - the message catalog is already "
                        f"structured to receive them without code changes.")
    p.add_argument("--include-appendix", action="store_true",
                   help="Append manifest + full tables for "
                        "03/04/05 to the report.")
    p.add_argument("--dry-run", action="store_true",
                   help="Render but do not write the output file.")
    p.add_argument("--yes", "-y", action="store_true",
                   help="Overwrite existing output without prompting.")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Print which CSV files were used / skipped.")
    p.add_argument("--export-prompt", type=Path, dest="export_prompt",
                   metavar="FILE",
                   help="Write the full AI analysis prompt (with report data "
                        "embedded) to FILE instead of sending it to an API. "
                        "The output is paste-ready for claude.ai, ChatGPT, "
                        "Gemini, or any LLM chat UI. "
                        "Does not require an API key or Claude CLI.")
    ai_grp = p.add_argument_group("AI analysis (requires 'anthropic' package)")
    ai_grp.add_argument("--ai", action="store_true",
                        help="Generate AI findings via Claude API. Appends "
                             "Section 9 to audit_report.md and writes "
                             "standalone audit_ai_findings.md.")
    ai_grp.add_argument("--ai-model", default=DEFAULT_AI_MODEL, dest="ai_model",
                        metavar="MODEL",
                        help=f"Claude model to use (default: {DEFAULT_AI_MODEL}).")
    ai_grp.add_argument("--ai-op-path", default=DEFAULT_AI_OP_PATH, dest="ai_op_path",
                        metavar="OP_PATH",
                        help="1Password op:// path for the Anthropic API key. "
                             "Used when ANTHROPIC_API_KEY env var is not set "
                             "(e.g. op://Private/Anthropic/credential).")
    return p.parse_args(argv)


def _load_patterns(path):
    if path is None:
        return dict(DEFAULT_PATTERNS)
    if not path.is_file():
        raise FileNotFoundError(f"patterns file not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    merged = dict(DEFAULT_PATTERNS)
    for key in ("app_host_patterns", "infra_host_patterns",
                "dba_host_patterns"):
        if key in raw:
            merged[key] = list(raw[key])
    return merged


def _confirm_overwrite(path, assume_yes):
    if not path.exists() or assume_yes:
        return True
    answer = input(f"Overwrite {path}? [y/N] ").strip().lower()
    return answer == "y"


def main(argv=None):
    args = parse_args(argv)

    # Activate selected language for all subsequent t() calls.
    global LANG
    LANG = args.lang

    bundle_dir = args.bundle.resolve()
    if not bundle_dir.is_dir():
        print(f"ERROR: bundle directory not found: {bundle_dir}",
              file=sys.stderr)
        return 2

    try:
        patterns = _load_patterns(args.patterns)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    classifier = HostClassifier(patterns)

    try:
        fp_patterns = load_fp_patterns(args.fp_patterns)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"ERROR loading FP patterns: {exc}", file=sys.stderr)
        return 2

    bundle = read_bundle(bundle_dir)
    files = bundle["_files"]
    if args.verbose:
        print(f"Bundle:     {bundle_dir}")
        print(f"Manifest:   {'yes' if bundle['_manifest'] else 'no'}")
        for qid in sorted(QUERY_FILES):
            label = QUERY_FILES[qid]
            status = "OK" if qid in files else "missing"
            print(f"  [{qid}] {label:<32} {status}")

    if not files:
        print(f"ERROR: no parseable CSV files found in {bundle_dir}",
              file=sys.stderr)
        return 2

    # Resolve top_n: explicit arg > manifest > fallback 20.
    # 0 means unlimited (None in render_table).
    if args.top_n is None:
        top_n = int(bundle.get("_manifest", {}).get("top_n") or 20)
    elif args.top_n == 0:
        top_n = None  # unlimited
    else:
        top_n = args.top_n

    # Section 8.1 tuning suggestions need actual policy DDL from
    # DBMS_METADATA (sql/16-policy-ddl.csv). Empty if unavailable -
    # the renderer falls back to a "DDL unavailable" note instead of
    # fabricating DDL from concat strings (per ai-analysis-rules.md
    # Section 4 / finding F2).
    policy_ddl_map = load_policy_ddl(bundle_dir)
    if args.verbose:
        if policy_ddl_map:
            print(f"Policy DDL: {len(policy_ddl_map)} policies loaded "
                  f"from 16-policy-ddl.csv")
        else:
            print("Policy DDL: 16-policy-ddl.csv missing or empty "
                  "(Section 8.1 will note 'DDL unavailable')")

    report_text = render_report(
        bundle, classifier, top_n, args.include_appendix,
        policy_ddl_map=policy_ddl_map,
    )

    if args.export_prompt:
        fp_candidates_export = detect_false_positives(
            bundle, fp_patterns, policy_ddl_map=policy_ddl_map
        )
        fp_ctx_export = render_fp_context_for_ai(fp_candidates_export, lang=LANG)
        _write_export_prompt(report_text, args.customer_prefix,
                             args.export_prompt, lang=LANG,
                             fp_context=fp_ctx_export)
        print(f"Wrote AI prompt export  -> {args.export_prompt}")
        return 0

    output = args.output or (bundle_dir / "audit_report.md")
    if args.dry_run:
        print(report_text)
        print(f"\n(dry-run: would write {output})", file=sys.stderr)
        if args.ai:
            print(
                f"(dry-run: would call Claude API model={args.ai_model})",
                file=sys.stderr,
            )
        return 0

    if not _confirm_overwrite(output, args.yes):
        print("Aborted.", file=sys.stderr)
        return 1

    output.write_text(report_text, encoding="utf-8")
    print(f"Wrote report            -> {output}")

    if args.ai:
        return _run_ai_analysis(
            args, bundle_dir, output, report_text,
            bundle=bundle, policy_ddl_map=policy_ddl_map,
            fp_patterns=fp_patterns,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
