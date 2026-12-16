#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# ------------------------------------------------------------------------------
# OraDBA - Oracle Database Infrastructure and Security, 5630 Muri, Switzerland
# ------------------------------------------------------------------------------
# Name.......: audit_report_messages.py
# Author.....: Stefan Oehrli (oes) stefan.oehrli@oradba.ch
# Editor.....: Stefan Oehrli
# Date.......: 2026.05.29
# Version....: 1.3.0
# Purpose....: Centralised user-facing message dictionary for audit_report.py.
#              Keeps every German string in one place so v1.1 can add an EN
#              translation by extending the dict; no code changes required.
# Notes......: Per tasks/rework-plan.md Phase D + Stefan's amendment of
#              2026-05-28: v1.0.0 ships German-only. Architecture supports
#              additional languages by extending MESSAGES with a new lang
#              key. Lightweight dict-based design - intentionally NOT gettext
#              (overkill for the ~50-100 strings expected).
#              docs/ai-analysis-rules.md is the rules contract referenced by
#              the AI prompt; it stays English (technical reference, not
#              user-facing report content).
# License....: Apache License Version 2.0
# ------------------------------------------------------------------------------
# CHANGE LOG:
# 2026.05.29  oes  v1.3.0: F1-F6a keys for v1.7.0 report features.        1.3.0
# 2026.05.28  oes  R3: add exec.sampling_note key (DE+EN); align version   1.2.0
#                  to repo SemVer.
# 2026.05.28  oes  R5: populate MESSAGES["en"] with full EN translations;  1.1.1
#                  add message keys for sections 3-10, executive summary,
#                  storage verdicts, and all remaining inline strings.
# 2026.05.28  oes  v1.1.0 initial: MESSAGES["de"] complete; architecture  1.1.0
#                  ready for EN via SUPPORTED_LANGUAGES extension.
# ------------------------------------------------------------------------------
"""Centralised message dictionary for audit_report.py.

Usage:

    from audit_report_messages import t, SUPPORTED_LANGUAGES

    title = t("report.title")
    intro = t("report.intro", dbsid="ORCLCDB", days=30)
"""

from typing import Any, Dict, List


SUPPORTED_LANGUAGES = ("de", "en")
"""Languages with a complete MESSAGES population."""

DEFAULT_LANGUAGE = "de"


MESSAGES: Dict[str, Dict[str, str]] = {
    "de": {
        # --- Report header / page title ---
        "report.page_title": "Audit-Trail Analyse - {dbsid} / {pdb}",
        "report.title": "Oracle Audit Trail Analyse",
        "report.subtitle": "Unified Auditing Pure Mode - DBSID: {dbsid}",
        "report.generated_at": "Generiert: `{ts}` | Bundle: `{bundle_name}`",
        "report.window": "Zeitfenster: {days} Tage | Top-N: {top_n}",
        "report.audit_mode": "Audit-Modus: **{audit_mode}**",

        # --- Executive summary labels ---
        "exec.dbsid": "**DBSID:** `{dbsid}`",
        "exec.pdb": "**PDB:** `{pdb}`",
        "exec.window": "**Zeitfenster:** letzte {days} Tage",
        "exec.top_n": "**Bundle Top-N:** {top_n}",
        "exec.generated": "**Bundle erzeugt:** {ts}",
        "exec.version": "**Bundle-Version:** {version}",
        "exec.sampling_note": (
            "> **Hinweis:** Sampling aktiv - Abfragen 08-12, 15 wurden auf "
            "{n} Zeilen begrenzt (`ROWNUM <= {n}`). Absolute Zaehler sind "
            "Schaetzwerte; relative Rangfolgen bleiben repraesentativ."
        ),

        # --- Section titles ---
        "section.executive_summary": "Executive Summary",
        "section.metrics": "Kennzahlen",
        "section.top3_volume": "Top 3 Volume-Treiber (Policy)",
        "section.host_summary": "Host-Klassifizierung (Zusammenfassung)",
        "section.01_config": "1. Audit-Konfiguration",
        "section.02_storage": "2. Trail Storage",
        "section.03_policy_inventory": "3. Policy-Inventar",
        "section.04_07_volumes": "4. Volumen-Verteilung",
        "section.04_1": "4.1 Policies",
        "section.04_2": "4.2 User",
        "section.04_3": "4.3 Actions",
        "section.04_4": "4.4 Objekte",
        "section.04_5": "4.5 Client-Programme",
        "section.04_6": "4.6 Policies x Hosts",
        "section.04_7": "4.7 Policies x User x Action",
        "section.05_connect_profile": "5. Connect-Profil",
        "section.05_1_hosts": "5.1 Hosts",
        "section.05_2_pattern": "5.2 Host-Pattern-Analyse",
        "section.05_3_matrix": "5.3 Connect-Matrix (Host x User x Programm)",
        "section.06_privileged": "6. Privileged Activity",
        "section.07_security_signals": "7. Security Signals",
        "section.07_1_failed": "7.1 Failed Logins",
        "section.07_2_offpath": "7.2 Off-Path Candidates",
        "section.07_2a_ctx": "7.2.1 Application Context (Szenario A)",
        "section.07_2b_pattern": "7.2.2 Pattern-basierte Klassifizierung (Szenario B)",
        "section.08_tuning": "8. Tuning-Empfehlungen",
        "section.08_1_when_clauses": "8.1 WHEN-Klausel-Vorschläge",
        "section.09_cis_coverage": "9. CIS Benchmark 5.1-5.5 - Policy-Abdeckung",
        "section.10_audit_roles": "10. Audit-Rollen - Mitglieder und Risiko-Flags",
        "section.appendix": "Anhang",
        "section.appendix_manifest": "Manifest",
        "section.appendix_full_data": "Vollständige Daten - {name}",

        # --- Table column labels ---
        "label.metric": "Metrik",
        "label.value": "Wert",
        "label.class": "Klasse",
        "label.host": "Host",
        "label.logins": "Logins",
        "label.host_count": "Anzahl Hosts",
        "label.distinct_users": "Distinct Users",
        "label.policy": "Policy",
        "label.events": "Events",
        "label.manifest": "Manifest",

        # --- Executive summary metric row labels ---
        "metric.pol_events": "Events (Policy-getrieben, Summe Top-N)",
        "metric.user_events": "Events (User-Summe Top-N)",
        "metric.failed_logins": "Failed Logins (Summe Top-N)",
        "metric.mandatory_events": "Events (ORA$MANDATORY)",
        "metric.active_policies": "Aktive Audit-Policies (Inventar)",
        "metric.storage_partitions": "Storage-Partitionen",

        "label.cis_control": "CIS Control",
        "label.cis_title": "Titel",
        "label.cis_policy": "Policy",
        "label.cis_exists": "Exists",
        "label.cis_enabled": "Enabled",
        "label.cis_verdict": "Verdict",
        "label.cis_custom": "Abgedeckt durch (Custom)",
        "label.cis_oracle": "Oracle-Policies",
        "label.role_target": "Ziel-Rolle",
        "label.role_grantee": "Grantee",
        "label.role_type": "Typ",
        "label.role_path": "Grant-Pfad",
        "label.role_admin": "Admin-Option",
        "label.role_flag": "Risk-Flag",

        # --- Audit-mode interpretation labels ---
        "audit_mode.pure": "Pure Mode (sauber)",
        "audit_mode.pure_intent": "Pure Mode (Legacy-Parameter gesetzt, ohne Effekt)",
        "audit_mode.pure_contaminated": "Pure Mode (alte AUD$-Daten vorhanden, kein Schreibverkehr)",
        "audit_mode.mixed": "Mixed Mode (Bericht ausserhalb des Scopes)",
        "audit_mode.unsupported": "Unified Auditing nicht aktiv (nicht unterstützt)",

        # --- Section 1 - mode blockquotes ---
        "mode.mixed_note": (
            "> **Mixed Mode erkannt** - dieser Bericht-Scope ist Pure Mode. "
            "Findings unterhalb sind unter dieser Annahme zu lesen; eine "
            "vollständige Analyse erfordert vorher die Migration auf "
            "Pure Mode (siehe /oracle-audit skill, Mixed-to-Pure)."
        ),
        "mode.pure_contaminated_note": (
            "> **Pure Mode mit Alt-Daten** - keine neuen Legacy-Schreibvorgänge, "
            "aber `SYS.AUD$` enthält noch alte Zeilen. Optional purgen mit "
            "`DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL(AUDIT_TRAIL_AUD_STD,...)`."
        ),
        "mode.pure_intent_note": (
            "> **Pure Mode, Legacy-Parameter gesetzt** - `audit_trail` Wert "
            "ist nicht `NONE`, hat in Pure Mode aber keine Wirkung. "
            "Empfehlung: beim nächsten Bounce `audit_trail = NONE` setzen."
        ),
        "mode.unsupported_note": (
            "> **Unified Auditing nicht aktiv** - dieser Tool-Scope ist nicht "
            "anwendbar. Vor weiterer Analyse Unified Auditing aktivieren."
        ),
        "mode.unknown_note": (
            "> _(audit_mode-Metadata fehlt - 01-config.sql wurde "
            "möglicherweise vor Phase C generiert. Pure-Mode-Annahmen "
            "gelten implizit; legacy-Parameter-Findings bitte selbst prüfen.)_"
        ),
        "mode.aud_recent_rows": (
            "> **Hinweis:** `SYS.AUD$` enthält {n} Zeilen aus "
            "den letzten 7 Tagen - aktive Mixed-Mode-Schreibvorgänge? "
            "Quelle prüfen (Traditional-AUDIT-Statements aktiv?)."
        ),
        "mode.legacy_params_footer": (
            "_Parameter mit `_(legacy)_` Markierung sind Mixed-Mode-Artefakte. "
            "Sie haben in Pure Mode keinen Effekt - Findings darauf sind "
            "False-Positive (siehe `docs/ai-analysis-rules.md` Section 2)._"
        ),

        # --- Section 2 - storage verdicts ---
        "storage.verdict_fmt": "**Verdict:** `{label}` - {note}",
        "storage.verdict_misconfig": (
            "AUD$UNIFIED Default-Tablespace ist `SYSAUX`. Audit-Daten "
            "und Data-Dictionary teilen sich denselben Tablespace - "
            "Empfehlung: `ALTER TABLE AUDSYS.AUD$UNIFIED MODIFY DEFAULT "
            "ATTRIBUTES TABLESPACE AUDIT_DATA;` (Tablespace `AUDIT_DATA` "
            "ggf. zuerst anlegen)."
        ),
        "storage.verdict_ok": (
            "Default- und alle Partitions-Tablespaces stehen auf "
            "`{tbs}`. Keine Massnahme erforderlich."
        ),
        "storage.verdict_transient_older": (
            "Default-Tablespace ist `{tbs_default}` (korrekt), aber "
            "ältere Partitionen liegen noch in: "
            "`{tbs_older}`. Optional: pro Partition "
            "`ALTER TABLE AUDSYS.AUD$UNIFIED MOVE PARTITION <name> "
            "TABLESPACE {tbs_default};` - keine Pflicht (kein Finding)."
        ),
        "storage.verdict_transient_current": (
            "Default-Tablespace wurde auf `{tbs_default}` umgestellt, "
            "aktuelle Partition liegt aber noch in `{tbs_current}`. "
            "Nächste Range-Partition wird in `{tbs_default}` angelegt "
            "(Auto-Partitionierung). Kein Finding."
        ),
        "storage.verdict_empty": (
            "AUD$UNIFIED hat noch keine Partition - das erste Event "
            "erzeugt eine Partition in `{tbs_default}`. Kein Finding."
        ),
        "storage.row_default": "Default für neue Partitionen",
        "storage.row_current": "Aktuelle Partition",
        "storage.row_older": "Ältere Partitionen",
        "storage.none": "_(keine)_",
        "storage.partitions_summary": (
            "Partitionen: {n} - Gesamt {rows} Zeilen / {mb} MB."
        ),
        "storage.verdict_unknown": (
            "> _(Tablespace-Metadata fehlt - 02-storage.sql wurde "
            "möglicherweise vor Phase C generiert. Manuelle Prüfung "
            "der Tablespace-Zuordnung erforderlich.)_"
        ),
        "storage.trail_mgmt": "**Trail-Management (Purge)**",
        "storage.purge_job_row": "Purge-Job (Unified Audit Trail)",
        "storage.last_arch_row": "Letzter Archivierungs-Zeitstempel",
        "storage.part_interval_row": "Partitions-Intervall",
        "storage.purge_warn_no_job": (
            "> ⚠️ **Kein Purge-Job konfiguriert** - "
            "`AUD$UNIFIED` wächst unbegrenzt."
        ),
        "storage.purge_warn_no_ts": (
            "> ⚠️ **Kein `LAST_ARCHIVE_TIMESTAMP` gesetzt** - "
            "der Purge-Job löscht keine Zeilen."
        ),
        "vol.ghost_events_note": (
            "> ℹ️ **Historische Events aus inaktiven Policies ({n}):** "
            "{total} Events insgesamt. Diese Policies waren aktiv, als "
            "die Events aufgezeichnet wurden, sind aber aktuell nicht "
            "aktiviert. Kein Handlungsbedarf."
        ),

        # --- Section 3 - policy inventory ---
        "policy.count": "Policies erfasst: **{n}**.",
        "policy.unique_count": (
            "**{n}** eindeutige Policies ({n_custom} Custom, "
            "{n_oracle} Oracle-supplied)."
        ),
        "policy.ora_count": "- Oracle-supplied (`ORA_*`): {n}",
        "policy.cust_count": "- Kunden-/Custom-Policies: {n}",
        "policy.see_appendix": "_Vollständige Aktionsliste verfügbar mit `--include-appendix`._",
        "section.03_detail": "3.1 Policy-Inventar - Vollständige Aktionsliste",
        "section.09_detail": "9.1 Abdeckende Policies - Detail",
        "label.ora": "ORA",
        "label.policy_option": "Option",
        "label.entity": "Entity",
        "label.entity_type": "Typ",
        "label.success_short": "S",
        "label.failure_short": "F",
        "label.condition": "Bedingung",
        "label.cis_controls": "CIS",
        "cis.detail_intro": (
            "Policies die mindestens eine CIS-Anforderung abdecken "
            "(gefiltert aus Policy-Inventar, ohne Duplikate pro Entity):"
        ),

        # --- Section 6 - privileged activity ---
        "section.06_intro": (
            "Aktivität privilegierter User (SYS, SYSTEM, Customer-DBA-Accounts). "
            "V2: umfasst auch BY GRANTED ROLE Ziele (z.B. C##ODB_ROLE_DBA-Holder) - "
            "diese werden dynamisch aus `AUDIT_UNIFIED_ENABLED_POLICIES` abgeleitet."
        ),

        # --- Section 7 - security signals / off-path ---
        "offpath.ctx_intro": (
            "Audit-Policies mit `SYS_CONTEXT`-Bedingung erkannt (Szenario A). "
            "Alle Records dieser Policies sind per Definition Off-Path-Zugriffe "
            "(die Policy feuert nur, wenn das Context-Flag FALSE oder NULL ist). "
            "Sicherheitsbewertung nach `docs/ai-analysis-rules.md` Abschnitt 2.6."
        ),
        "offpath.ctx_found": (
            "**{n} Context-Attribut(e)** in Policy-Bedingungen erkannt:"
        ),
        "offpath.ctx_none": (
            "_Kein Application Context (SYS_CONTEXT) in Audit-Policy-Bedingungen "
            "gefunden. Off-Path-Detection basiert ausschliesslich auf "
            "Pattern-Matching (Szenario B, Abschnitt 7.2.2)._"
        ),
        "offpath.ctx_hint_null": (
            "> **Hinweis NULL-Fallback:** Policy-Bedingungen sollten "
            "`!= 'TRUE' OR IS NULL` verwenden (nicht `= 'FALSE'`), damit "
            "Sessions ohne gesetzten Context (Trigger-Fehler) konservativ "
            "auditiert werden."
        ),
        "offpath.ctx_label_ctx": "Context",
        "offpath.ctx_label_attr": "Attribut",
        "offpath.ctx_label_policies": "Policies",
        "offpath.pattern_intro": (
            "Host-Klassifizierung aus `12_distinct_hosts.csv` anhand der "
            "konfigurierten Pattern-Listen (app / infra / dba). "
            "Hosts ohne Treffer = **OFF-PATH**."
        ),
        "offpath.none": (
            "_Keine OFF-PATH-Hosts identifiziert - alle Quell-Hosts "
            "matchen App/Infra/DBA-Pattern._"
        ),
        "offpath.found": (
            "**{n} Off-Path-Host(s)** - Hosts die "
            "weder dem App-, Infra- noch DBA-Pattern entsprechen:"
        ),
        "offpath.hint": (
            "> **Hinweis:** OFF-PATH-Hosts identifiziert. "
            "Detail in Kapitel 7 (Security Signals)."
        ),

        # --- Section 9 - CIS coverage ---
        "cis.fail_count": (
            "> **{n} von {total} CIS-Anforderungen nicht abgedeckt** "
            "(FAIL). Keine aktive Custom-Policy deckt diese Anforderungen ab."
        ),
        "cis.partial_count": (
            "> **{n} CIS-Anforderung(en) nur teilweise abgedeckt** "
            "(PARTIAL). Abdeckung besteht, aber mit WHEN-Bedingung oder "
            "eingeschränktem User-Scope."
        ),
        "cis.warn_count": (
            "> **{n} CIS-Policy/ies vorhanden aber deaktiviert** "
            "(WARN). Policies existieren, sind aber nicht aktiv."
        ),
        "cis.all_pass": "> Alle CIS {cis_range} Anforderungen vollständig abgedeckt (PASS).",
        "cis.coverage_note": (
            "_Abdeckung wird durch Aktions-Vergleich ermittelt (nicht durch Policy-Namen). "
            "PARTIAL = Policy mit WHEN-Bedingung oder eingeschränktem User-Scope. "
            "Oracle-supplied Policies werden informativ gezeigt, beeinflussen das Verdict nicht._"
        ),
        "cis.source": "Quelle: `17_cis_coverage.csv`",

        # --- Section 10 - audit roles ---
        "roles.review_count": (
            "> **{n} Eintrag/Eintraege mit erhöhtem Risiko** "
            "(WARN/REVIEW) - manuelle Prüfung der Grantees empfohlen."
        ),
        "roles.source": "Quelle: `18_audit_roles.csv`",

        # --- Source / data-origin notes ---
        "note.source_01": "Quelle: `01-config.csv` (DBMS_AUDIT_MGMT, init-Parameter, Instanz)",
        "note.source_02": "Quelle: `02-storage.csv` (AUD$UNIFIED Partitionen, Tablespace-Zuordnung)",
        "note.no_data": "_(keine Daten verfügbar)_",
        "note.ai_generated": "> Automatisch generierte Analyse - Findings sind zu verifizieren.",
        "note.policy_ddl_unavailable": (
            "_(Policy-DDL nicht verfügbar - `sql/16-policy-ddl.csv` fehlt im Bundle "
            "oder ohne `AUDIT_ADMIN`-Privileg generiert. Vorschlag übersprungen.)_"
        ),
        "note.tuning_disclaimer": (
            "> **Hinweis:** Templates sind als Diskussionsgrundlage gedacht. "
            "WHEN-Klauseln sind policy-spezifisch - vor dem Einsatz manuell "
            "review-en und gegen Compliance-Anforderungen prüfen."
        ),
        "note.csv_missing": "_({fname} nicht im Bundle)_",
        "note.offpath_skipped": (
            "_(Off-Path-Analyse übersprungen - 12_distinct_hosts fehlt)_"
        ),
        "note.hosts_unclassifiable": (
            "_(Hosts nicht klassifizierbar - 12_distinct_hosts fehlt)_"
        ),
        "note.csv_missing_cis": (
            "> _(17_cis_coverage.csv fehlt im Bundle - "
            "SQL/17-cis-coverage.sql wurde nicht ausgeführt oder ist "
            "nicht in diesem Bundle enthalten.)_"
        ),
        "note.cis_no_data": "> _(Keine CIS-Coverage-Daten vorhanden.)_",
        "note.csv_missing_roles": (
            "> _(18_audit_roles.csv fehlt im Bundle - "
            "SQL/18-audit-roles.sql wurde nicht ausgeführt oder ist "
            "nicht in diesem Bundle enthalten.)_"
        ),
        "note.roles_no_data": "> _(Keine Audit-Rollen-Daten vorhanden.)_",

        # --- Section 8.1 specific ---
        "tuning.intro": (
            "Top Noise-Kandidaten (High-Volume Kombinationen aus Policy / User / "
            "Action / Programm). Pro Kandidat folgt die aktuelle Policy-DDL plus "
            "vorgeschlagene WHEN-Klausel-Erweiterungen. Vorschläge sind "
            "Bedingungs-Ausdrücke mit fertiger Anweisung - die Anwendung erfolgt manuell via "
            "`ALTER AUDIT POLICY ... CONDITION '...' EVALUATE PER ...;` "
            "(per ai-analysis-rules.md Section 4)."
        ),
        "tuning.csv_missing": "_(15-noise-candidates.csv nicht im Bundle)_",
        "tuning.no_candidates": "_Keine Noise-Kandidaten - keine Tuning-Empfehlung._",
        "tuning.candidate_header": "Kandidat {n}",
        "tuning.observed_combo": "Beobachtete Kombination",
        "tuning.current_ddl_label": "Aktuelle Policy-DDL (DBMS_METADATA.GET_DDL)",
        "tuning.existing_when": "Bestehende WHEN-Klausel",
        "tuning.no_existing_when": "_(keine bestehende WHEN-Klausel)_",
        "tuning.suggestion_header": "Kandidat {n} - Variante {v}: {label}",
        "tuning.suppress_user": "Benutzer {user} in {policy} ausschliessen",
        "tuning.suppress_program": "Programm {program} in {policy} ausschliessen",
        "tuning.suppress_combo": "Kombination {user}/{program} in {policy} ausschliessen",
        "tuning.no_template": "Kein automatisches Template ableitbar für {policy}",
        "tuning.apply_instructions": "Anwendung (manuell)",
        "tuning.apply_template": (
            "Erweitere die Bedingung von `{policy}` um den oben gezeigten Ausdruck: "
            "`ALTER AUDIT POLICY ... CONDITION` ersetzt die gesamte Bedingung, "
            "die Anweisung enthält deshalb `(bestehend) AND (neu)`. "
            "Rückgängig: `ALTER AUDIT POLICY {policy} CONDITION DROP;` entfernt "
            "die Bedingung ganz (Vorsicht: dann auditiert die Policy wieder alles)."
        ),
        "tuning.alter_label": "Anweisung",
        "tuning.eval_unknown": (
            "> **Hinweis:** `EVALUATE PER` der Policy ist unbekannt (keine DDL im "
            "Bundle) - `PER STATEMENT` ist angenommen. Vor dem Einsatz gegen "
            "`AUDIT_UNIFIED_POLICIES.CONDITION_EVAL_OPT` prüfen."
        ),
        "tuning.rationale_user": (
            "Filtere Events vom Benutzer `{user}` aus. Anwendbar "
            "wenn `{user}` ein deterministischer Service-Account "
            "ist und seine Aktionen aus dem Audit-Scope ausgeschlossen "
            "werden dürfen (Compliance-Prüfung erforderlich)."
        ),
        "tuning.rationale_program": (
            "Filtere Events vom Client-Programm `{program}` aus. "
            "Sinnvoll bei automatisierten Monitoring- oder "
            "Backup-Tools mit hohem Aktivitäts-Volumen."
        ),
        "tuning.rationale_combo": (
            "Engste Suppression: nur die exakte Kombination "
            "`{user}` / `{program}` wird ausgeblendet. Andere "
            "Benutzer mit dem gleichen Programm und `{user}` mit "
            "anderen Programmen bleiben weiterhin auditiert."
        ),
        "tuning.rationale_no_template": (
            "Weder `dbusername` noch `client_program_name` liefern "
            "eine eindeutige Suppression-Heuristik. Manuelle Analyse "
            "der Action `{action}` erforderlich."
        ),

        # --- F1: 7.2.1 Context-Policy event list ---
        "offpath.ctx_events_header": "Events unter diesen Context-Policies (Top-N, aus 05_policy_user_action.csv)",
        "offpath.ctx_events_none": "_(keine Events unter diesen Policies im Zeitfenster)_",
        "label.user": "User",
        "label.action": "Action",
        "label.return_code_short": "RC",

        # --- F2: 7.2.2 user column ---
        "label.users": "Users",

        # --- F3: AI section headers (language-aware) ---
        "ai.section_title": "12. AI-Findings (Claude)",
        "ai.generated_line": "> Generiert: `{ts}` | Modell: `{model}`  ",
        "ai.disclaimer": "> Automatisch generierte Analyse - Findings sind zu verifizieren.",
        "ai.standalone_title": "# AI-Findings - Audit Trail Analyse",
        "ai.standalone_generated": "Generiert",
        "ai.standalone_model": "Modell",
        "ai.standalone_dbsid": "DBSID",
        "ai.footer": "_Generiert von `audit_report.py` v{version} via Claude API_",
        "ai.fp_section_note": "  incl. {n} FP-Verdacht(e) in Abschnitt 13",

        # --- F4: Exec summary AI placeholder ---
        "metric.ai_findings": "AI-Analyse",
        "metric.ai_pending": "ausstehend (--ai Flag)",
        "metric.ai_done": "Section 12 - {n} Finding(s)",

        # --- F5: Uncovered users ---
        "section.07_3_uncovered": "7.3 Benutzer ohne Non-Logon Policy-Abdeckung",
        "metric.uncovered_users": "Principals ohne Policy-Abdeckung",
        "uncovered.all_users_note": (
            "_ALL USERS Policy mit Non-Logon-Aktionen aktiv - "
            "alle Principals gelten als abgedeckt._"
        ),
        "uncovered.none": "_Alle Principals durch Non-Logon Policies abgedeckt._",
        "uncovered.found": "**{n} Principal(s)** ohne Non-Logon Policy-Abdeckung (P1=direkt, P2=via Rolle):",
        "uncovered.intro": (
            "Principals (User-Accounts und Rollen aus `DBA_USERS` / `DBA_ROLES`, "
            "nicht Oracle-supplied, Account-Status OPEN) ohne Abdeckung durch eine "
            "aktuell aktive Non-Logon Audit-Policy. "
            "P1 = direkte BY USER Bindung; "
            "P2 = via BY GRANTED ROLE (Tiefe 1, direkte Grants)."
        ),
        "uncovered.depth_note": (
            "_Hinweis: Indirekte Rollen-Ketten (Rolle -> Rolle -> User) "
            "werden nicht traversiert. Für vollständige Prüfung "
            "`SESSION_ROLES` im Kontext des jeweiligen Users prüfen._"
        ),
        "uncovered.source": "Quelle: `21_uncovered_users.csv`",
        "uncovered.csv_missing": "_(21_uncovered_users.csv nicht im Bundle)_",
        "label.principal": "Principal",
        "label.principal_type": "Typ",
        "label.covered_direct": "P1 (Direkt)",
        "label.covered_role": "P2 (Via Rolle)",

        # --- F7: Blind-Spot report (23/24) ---
        "section.07_4_blind_spot": "7.4 Blind-Spot-Analyse (Audit-Abdeckung)",
        "metric.blind_spots": "Benutzer ohne Audit-Abdeckung (Blind Spots)",
        "blind_spot.intro": (
            "Prüft für jeden Datenbankbenutzer, ob mindestens eine aktive "
            "Customer-Policy mit Non-Logon-Aktionen greift. Bewertet alle drei "
            "Oracle-Zuweisungsformen: BY USER (direkt), BY GRANTED ROLE "
            "(transitiv inkl. PUBLIC) und EXCEPT USER. Oracle-supplied Policies "
            "(z.B. ORA_SECURECONFIG) werden separat ausgewiesen, zählen aber "
            "nicht zur Kundenkonfiguration. Status BLIND_SPOT = kein "
            "Kundenpolicy-Schutz; EXCLUDED_EXCEPT = bewusste Ausnahme."
        ),
        "blind_spot.none": "_Keine Blind Spots gefunden - alle Benutzer durch mindestens eine Customer-Policy abgedeckt._",
        "blind_spot.found": (
            "**{n} handlungsrelevante(r) Blind Spot(s)** - Customer-Accounts "
            "ohne Customer-Policy, die sich noch anmelden können:"
        ),
        "blind_spot.csv_missing": "_(23_blind_spot_pdb.csv / 24_blind_spot_cdb.csv nicht im Bundle)_",
        "blind_spot.except_note": (
            "**EXCLUDED_EXCEPT** - {n} bewusste Ausnahme(n), keine "
            "Abdeckungslücke. Gruppiert nach Policy, aus der ausgeklammert wird:"
        ),
        "metric.blind_spots_value": "{total} (davon handlungsrelevant: {actionable})",
        "blind_spot.sc_users": "Benutzer (Zeilen) analysiert",
        "blind_spot.sc_customer": "davon Customer-Accounts",
        "blind_spot.sc_oracle": "davon Oracle-Maintained",
        "blind_spot.sc_covered": "Customer-Accounts mit Customer-Policy",
        "blind_spot.sc_except": "Bewusste Ausnahmen (EXCLUDED_EXCEPT)",
        "blind_spot.sc_blind": "Blind Spots (total)",
        "blind_spot.sc_actionable": "Blind Spots handlungsrelevant",
        "blind_spot.container_intro": (
            "**Container-Matrix** - eine Zeile pro offenem Container. "
            "`ACTIONABLE` = Blind Spots auf Customer-Accounts, die sich noch "
            "anmelden können. Ein Container mit vielen Blind Spots und ohne "
            "aktive Customer-Policy ist der eigentliche Befund, nicht die "
            "einzelnen Benutzer."
        ),
        "blind_spot.container_note": (
            "_Hinweis: `CONTAINERS()` liefert nur **offene** Container. Eine "
            "PDB im Status `MOUNTED` fehlt in dieser Matrix - ihre Abwesenheit "
            "bedeutet nicht \"sauber\". Gegenprüfung: "
            "`SELECT con_id, name, open_mode FROM v$pdbs;`_"
        ),
        "blind_spot.matrix_intro": (
            "**Abdeckungsmatrix** - Accountklasse x Anmeldefähigkeit x "
            "Coverage-Status. Da immer der beste Coverage-Pfad gewinnt, sind "
            "die Spalten disjunkt und summieren sich zur Zeilenanzahl."
        ),
        "blind_spot.matrix_note": (
            "_`LOGIN` = kann sich dieser Account noch anmelden "
            "(`account_status` enthält kein `LOCKED`). Ein Blind Spot auf "
            "einem gesperrten Account ist Housekeeping, kein Risiko._"
        ),
        "blind_spot.class_customer": "Customer",
        "blind_spot.class_oracle": "Oracle",
        "blind_spot.login_yes": "ja",
        "blind_spot.login_no": "nein",
        "blind_spot.col_class": "Klasse",
        "blind_spot.col_login": "Login",
        "blind_spot.col_covered": "Abgedeckt",
        "blind_spot.col_except": "Except",
        "blind_spot.col_blind": "Blind",
        "blind_spot.col_actionable": "Handlungsrelevant",
        "blind_spot.none_actionable": (
            "_{n} Blind Spot(s) vorhanden, aber keiner davon handlungsrelevant "
            "- alle betreffen gesperrte oder Oracle-Maintained Accounts._"
        ),
        "blind_spot.truncated": (
            "_{shown} Zeile(n) angezeigt; **{n} weitere wurden durch "
            "`--top-n` unterdrückt.** Vollständige Liste: "
            "`23_blind_spot_pdb.csv` / `24_blind_spot_cdb.csv` im Bundle, "
            "Spalte `actionable = Y`._"
        ),
        "blind_spot.rest_note": (
            "_Zusätzlich existieren **{n} weitere Blind Spot(s)**, die hier "
            "nicht aufgelistet sind: gesperrte und/oder Oracle-Maintained "
            "Accounts. Sie sind Housekeeping, kein akutes Risiko - "
            "nachzulesen in der CSV mit `coverage_status = BLIND_SPOT` und "
            "`actionable = N`._"
        ),
        "blind_spot.and_more": " (+{n} weitere)",
        # --- Block D: name-pattern grouping ---
        "blind_spot.groups_intro": (
            "**Gruppierung nach Namensmuster** (nur handlungsrelevante Blind "
            "Spots, ab {n} Mitgliedern). Eine Gruppe ist ein Befund mit einer "
            "Massnahme - eine Policy für das Muster oder eine Entscheidung, "
            "es auszunehmen. Die Mitglieder stehen einzeln in der Tabelle "
            "oben."
        ),
        "blind_spot.groups_note": (
            "_Die Mustererkennung ist bewusst konservativ: nur eine "
            "abschliessende Ziffernfolge wird zu `*` zusammengefasst, und nur "
            "ab einem Stamm von 4 Zeichen. Alles andere bleibt ungruppiert - "
            "ein zu grobes Muster würde einen Einzelbefund in einer Gruppe "
            "verstecken._"
        ),
        "blind_spot.groups_pseudonymised": (
            "_Gruppierung nach Namensmuster übersprungen: die Principals in "
            "diesem Bundle sind pseudonymisiert (`DBUSER_nnn`). Namensmuster "
            "wie `APP_DEV_*` existieren dort nicht mehr - jeder Principal "
            "würde in eine einzige Sammelgruppe fallen. Für die Gruppierung "
            "`sql/standalone/blind-spot-pdb.sql` bzw. `blind-spot-cdb.sql` "
            "direkt auf dem Datenbanksystem ausführen, wo die echten Namen "
            "vorliegen._"
        ),
        "blind_spot.ungrouped": "(ungruppiert)",
        "blind_spot.col_pattern": "Muster",
        "blind_spot.col_members": "Mitglieder",
        "blind_spot.col_pdbs": "PDBs",
        "blind_spot.col_example": "Beispiel",

        # --- F8: Policy effectiveness (25/26) ---
        "section.07_5_policy_eff": "7.5 Policy-Wirksamkeit (greift die Policy überhaupt?)",
        "policy_eff.intro": (
            "Die Umkehrsicht zu 7.4. Abschnitt 7.4 geht die Benutzer durch und "
            "meldet die nicht abgedeckten; hier werden die Policy-Aktivierungen "
            "durchgegangen und die gemeldet, die **niemanden erreichen**. Eine "
            "Policy auf einen gelöschten Benutzer oder auf eine Rolle ohne "
            "Grantees sieht in `AUDIT_UNIFIED_ENABLED_POLICIES` korrekt aus und "
            "auditiert nichts. Abschnitt 7.4 kann das nicht zeigen: eine Policy, "
            "die keine Abdeckung beisteuert, ist dort nicht von einer Policy zu "
            "unterscheiden, die es nie sollte. Eine Zeile pro Policy x "
            "Aktivierungsform x Entity - eine Policy hat regelmässig mehrere, "
            "etwa `BY GRANTED ROLE` plus zusätzlich `BY USER SYS`."
        ),
        "policy_eff.none": (
            "_Alle {n} Aktivierungszeile(n) der Customer-Policies lösen auf und "
            "erreichen mindestens ein Konto - keine tote Policy._"
        ),
        "policy_eff.found": (
            "**{n} von {total} Aktivierungszeile(n) erreichen niemanden.** "
            "Diese Policies sind aktiv, sehen korrekt konfiguriert aus und "
            "auditieren nichts:"
        ),
        "policy_eff.verdict_legend": (
            "_`ENTITY_MISSING` - der benannte Benutzer oder die Rolle existiert "
            "nicht (gelöscht, umbenannt, Tippfehler). `ROLE_NO_GRANTEES` - die "
            "Rolle existiert, aber kein Konto hält sie (transitiv, PUBLIC "
            "eingerechnet). `NO_USERS` - löst auf, erreicht aber kein Konto._"
        ),
        "policy_eff.exclusion_dead_note": (
            "_Zusätzlich {n} `EXCLUSION_DEAD`: eine `EXCEPT`-Klausel nennt einen "
            "nicht existierenden Benutzer. Keine Abdeckungslücke, aber ein "
            "Hinweis, dass die Policy von der Realität abgedriftet ist._"
        ),
        "policy_eff.truncated": (
            "_**{n} weitere Zeile(n) wurden durch `--top-n` unterdrückt.** "
            "Vollständige Liste: `25_policy_effectiveness.csv` / "
            "`26_policy_effectiveness_cdb.csv` im Bundle._"
        ),
        "policy_eff.csv_missing": (
            "_(25_policy_effectiveness.csv / 26_policy_effectiveness_cdb.csv "
            "nicht im Bundle - Sammlung mit einer älteren Tool-Version erstellt.)_"
        ),
        "policy_eff.col_verdict": "Befund",
        "policy_eff.col_option": "Aktivierungsform",
        "policy_eff.col_entity": "Entity",
        "policy_eff.col_entity_type": "Typ",
        "policy_eff.source_pdb": "Quelle: `25_policy_effectiveness.csv`",
        "policy_eff.source_cdb": "Quelle: `26_policy_effectiveness_cdb.csv`",
        "section.07_6_noise_sig": "7.6 Rauschsignaturen (was ein Auswertungsfilter verbergen würde)",
        "noise_sig.intro": (
            "Die Abfrage zählt Trail-Records, die auf die Auswertungsfilter "
            "N1-N3 passen. Es wird nichts gefiltert: die übrigen Abschnitte "
            "und der Trail bleiben vollständig. Die Tabelle zeigt, was ein "
            "Filter im Report oder im SIEM-Ingest ausblenden würde. N1 = "
            "interne GRANTs von `SYS` an `SYS` auf Redefinition-, Statistik- "
            "und Data-Pump-Temp-Objekte; N2 = Oracle-Text-Internas "
            "(`DR$`, `DR#`, ...) in einem Schema mit `CTXSYS`-Index; N3 = "
            "Pflege des Optimizer-, AWR- und Advisor-Repositorys durch `SYS`."
        ),
        "noise_sig.none": (
            "Keine Records auf N1-N3, der Negativliste oder dem "
            "`DR$`-Alarm im Analysezeitraum."
        ),
        "noise_sig.alarm": (
            "**Alarm N2-ALARM: {n} Events** auf `DR$`/`DR#`-Objekten in einem "
            "Schema ohne Oracle-Text-Index (auch `SYS`/`AUDSYS`). Das ist kein "
            "Rauschen, sondern ein Befund - Objektname, Ausführenden und "
            "Zeitpunkt im Trail prüfen. Harmlose Ursache: ein Text-Index, der "
            "im Zeitraum gelöscht wurde."
        ),
        "noise_sig.legend": (
            "_Filterbar = `YES` nur für N1-N3 mit `RETURN_CODE = 0`. Ein "
            "fehlgeschlagenes Statement mit derselben Signatur bleibt sichtbar "
            "(möglicher Tastversuch). `NEVER` = Negativliste (Trail selbst, "
            "`USER$`, Rechte-, Link-, Passwort- und TDE-Kataloge, `MLOG$_%`, "
            "`AQ$%`) - nie filtern, auch wenn eine Regel technisch passt. "
            "Kein Filter auf einen Namen allein (`%$%`): er verbirgt die "
            "Negativliste und ist mit der Wahl eines Objektnamens umgangen._"
        ),
        "noise_sig.truncated": (
            "_{n} weitere Zeilen. Vollständige Liste: "
            "`27_noise_signatures.csv` im Bundle._"
        ),
        "noise_sig.csv_missing": (
            "_(27_noise_signatures.csv nicht im Bundle - Bundle mit "
            "ora-db-audit 1.11.0 oder neuer sammeln.)_"
        ),
        "noise_sig.col_rule": "Regel",
        "noise_sig.col_schema": "Schema",
        "noise_sig.col_events": "Events",
        "noise_sig.col_filterable": "davon filterbar",
        "noise_sig.col_filterable_flag": "Filterbar",
        "noise_sig.col_rc": "Return-Code",
        "noise_sig.col_objects": "Objekte",
        "noise_sig.col_first": "Erstes Event (UTC)",
        "noise_sig.col_last": "Letztes Event (UTC)",
        "noise_sig.source": "Quelle: `27_noise_signatures.csv`",
        "blind_spot.source_pdb": "Quelle: `23_blind_spot_pdb.csv`",
        "blind_spot.source_cdb": "Quelle: `24_blind_spot_cdb.csv`",
        "label.coverage_status": "Coverage-Status",
        "label.count": "Anzahl",
        "label.pdb_name": "PDB",
        "label.oracle_maintained": "Oracle-Maintained",
        "label.account_status": "Account-Status",
        "label.ora_supplied_cover": "Oracle-Supplied Cover",
        "label.excepted_policies": "Ausgenommene Policies",

        # --- F6a: Policy DDL section (custom only) ---
        "section.11_policy_ddl": "11. Policy-Definitionen (Custom)",
        "policy_ddl.section_intro": (
            "DDL-Definitionen aller Custom Audit-Policies aus "
            "`DBMS_METADATA.GET_DDL`. Oracle-supplied Policies werden ausgeblendet. "
            "Dient als Referenz für Policy-Analyse und Anpassungsvorschläge."
        ),
        "policy_ddl.none": (
            "_Keine Custom Policy-DDL verfügbar - "
            "`16_policy_ddl.csv` fehlt oder wurde ohne `AUDIT_ADMIN`-Privileg erzeugt._"
        ),
        "policy_ddl.source": "Quelle: `16_policy_ddl.csv` (DBMS_METADATA.GET_DDL)",

        # --- V2 alignment (G-05 to G-11) ---

        # G-05: Adhoc-Policy-Detection (Section 3)
        "policy.adhoc_warn": (
            "> ⚠️ **ACTIONS-ALL-Policy aktiv: {policies}** - "
            "Diese Policy(s) sind für alle Aktionen aktiviert (keine Einschränkung). "
            "Typischer Einsatz: Incident-Analyse. Nach Abschluss der Untersuchung "
            "deaktivieren (`NOAUDIT POLICY <name>`) um Trail-Volumen zu begrenzen."
        ),

        # N-04: ISDBA exclusion in OFFPATH (FP-005, Section 7)
        "offpath.isdba_exclusion_note": (
            "> ℹ️ **ISDBA-Sessions nicht in Off-Path-Records:** "
            "`ODB_LOC_APP_OFFPATH_V2` schliesst SYSDBA-Verbindungen (`ISDBA = TRUE`) "
            "via WHEN-Klausel explizit aus. SYS-DML wird stattdessen durch "
            "`ODB_LOC_PRIV_DBA_ALL_V2` erfasst. Fehlen von SYS-DML in Off-Path ist erwartet."
        ),

        # G-08: 26ai DDL actions note (Section 9)
        "cis.26ai_ddl_note": (
            "> ℹ️ **Oracle 26ai-spezifische DDL-Actions:** `ODB_LOC_DDL_ALL_V2` "
            "enthält Aktionen die nur auf Oracle 26ai existieren: "
            "`MLE MODULE`, `MLE ENV`, `DOMAIN`, `PROPERTY GRAPH`. "
            "Auf Oracle 19c werden diese beim Deployment übersprungen "
            "(ORA-46351). CIS {cis_ddl} Abdeckung gilt unabhängig von der "
            "installierten DB-Version."
        ),

        # G-09: Off-path V2 cross-reference note (Section 7.2)
        "offpath.v2_crossref_note": (
            "> ℹ️ **V2 Off-Path-Detection aktiv:** Eine OFFPATH-Policy mit "
            "`SYS_CONTEXT`-WHEN-Bedingung ist deployiert. "
            "Records in `UNIFIED_AUDIT_TRAIL` unter dieser Policy sind "
            "per Definition Off-Path (WHEN-Bedingung feuerte = Context-Flag FALSE/NULL). "
            "Szenario A (Application Context, 7.2.1) zeigt Policy-getaggte Events. "
            "Szenario B (Pattern-basiert, 7.2.2) ist ein unabhängiger, "
            "kontextfreier Fallback - beide Sichten sind komplementär."
        ),

        # G-04 + G-10: Section 6 subsections
        "section.06_1_priv": "6.1 Privilegierte User-Aktivität",
        "section.06_2_crit_pkg": "6.2 Kritische Packages - CIS {cis_pkg} (ODB_LOC_CRIT_PKG_V2)",
        "section.06_3_dev": "6.3 Developer-Aktivität (BY-USER Policy-Bindungen)",
        "section.06_2_intro": (
            "EXECUTE-Events auf die kritischen SYS-Packages aus CIS Benchmark {cis_pkg} "
            "(Scope: `ODB_LOC_CRIT_PKG_V2`). Zeigt wer welches sicherheitskritische "
            "Package wann und von wo ausgeführt hat."
        ),
        "section.06_3_intro": (
            "Custom Audit-Policies mit BY-USER Bindung (kein SYS/SYSTEM/Standard-Account). "
            "Zeigt ob eine Developer-Audit-Policy (`ODB_LOC_DEV_ALL_V2` oder äquivalent) "
            "aktiv und korrekt gebunden ist."
        ),
        "pkg.no_events": (
            "_Keine EXECUTE-Events auf kritische SYS-Packages im Analysefenster._"
        ),
        "pkg.policy_missing_note": (
            "> ℹ️ **Hinweis:** Keine aktive Policy mit `CRIT_PKG` im Namen gefunden. "
            "Events kommen möglicherweise nur von `ORA$MANDATORY` (DBMS_FGA, "
            "DBMS_AUDIT_MGMT). `ODB_LOC_CRIT_PKG_V2` deployen und aktivieren "
            "für vollständige CIS {cis_pkg} Abdeckung."
        ),
        "dev.policies_found": (
            "**{n} BY-USER Policy-Bindung(en)** für nicht-Standard-Accounts aktiv:"
        ),
        "dev.hint": (
            "_Hinweis: Developer-Audit-Events erscheinen in Abschnitt 4 "
            "(Policy-Volumen) unter der jeweiligen Policy. "
            "Kein separater Developer-Bericht in diesem Tool - "
            "für detaillierte Auswertung `05_policy_user_action.csv` filtern._"
        ),
        "dev.none_found": (
            "_Keine BY-USER Policy-Bindungen für nicht-Standard-Accounts. "
            "Entweder kein Developer-Audit konfiguriert oder "
            "Developer-Accounts entsprechen Standard-Account-Mustern._"
        ),
    },
    "en": {
        # --- Report header / page title ---
        "report.page_title": "Audit Trail Analysis - {dbsid} / {pdb}",
        "report.title": "Oracle Audit Trail Analysis",
        "report.subtitle": "Unified Auditing Pure Mode - DBSID: {dbsid}",
        "report.generated_at": "Generated: `{ts}` | Bundle: `{bundle_name}`",
        "report.window": "Time window: {days} days | Top-N: {top_n}",
        "report.audit_mode": "Audit mode: **{audit_mode}**",

        # --- Executive summary labels ---
        "exec.dbsid": "**DBSID:** `{dbsid}`",
        "exec.pdb": "**PDB:** `{pdb}`",
        "exec.window": "**Time window:** last {days} days",
        "exec.top_n": "**Bundle Top-N:** {top_n}",
        "exec.generated": "**Bundle generated:** {ts}",
        "exec.version": "**Bundle version:** {version}",
        "exec.sampling_note": (
            "> **Note:** Sampling active - queries 08-12, 15 were limited to "
            "{n} rows (`ROWNUM <= {n}`). Absolute counts are estimates; "
            "relative rankings remain representative."
        ),

        # --- Section titles ---
        "section.executive_summary": "Executive Summary",
        "section.metrics": "Key Metrics",
        "section.top3_volume": "Top 3 Volume Drivers (Policy)",
        "section.host_summary": "Host Classification (Summary)",
        "section.01_config": "1. Audit Configuration",
        "section.02_storage": "2. Trail Storage",
        "section.03_policy_inventory": "3. Policy Inventory",
        "section.04_07_volumes": "4. Volume Distribution",
        "section.04_1": "4.1 Policies",
        "section.04_2": "4.2 Users",
        "section.04_3": "4.3 Actions",
        "section.04_4": "4.4 Objects",
        "section.04_5": "4.5 Client Programs",
        "section.04_6": "4.6 Policies x Hosts",
        "section.04_7": "4.7 Policies x User x Action",
        "section.05_connect_profile": "5. Connect Profile",
        "section.05_1_hosts": "5.1 Hosts",
        "section.05_2_pattern": "5.2 Host Pattern Analysis",
        "section.05_3_matrix": "5.3 Connect Matrix (Host x User x Program)",
        "section.06_privileged": "6. Privileged Activity",
        "section.07_security_signals": "7. Security Signals",
        "section.07_1_failed": "7.1 Failed Logins",
        "section.07_2_offpath": "7.2 Off-Path Candidates",
        "section.07_2a_ctx": "7.2.1 Application Context (Scenario A)",
        "section.07_2b_pattern": "7.2.2 Pattern-based Classification (Scenario B)",
        "section.08_tuning": "8. Tuning Recommendations",
        "section.08_1_when_clauses": "8.1 WHEN Clause Suggestions",
        "section.09_cis_coverage": "9. CIS Benchmark 5.1-5.5 - Policy Coverage",
        "section.10_audit_roles": "10. Audit Roles - Members and Risk Flags",
        "section.appendix": "Appendix",
        "section.appendix_manifest": "Manifest",
        "section.appendix_full_data": "Full Data - {name}",

        # --- Table column labels ---
        "label.metric": "Metric",
        "label.value": "Value",
        "label.class": "Class",
        "label.host": "Host",
        "label.logins": "Logins",
        "label.host_count": "Host Count",
        "label.distinct_users": "Distinct Users",
        "label.policy": "Policy",
        "label.events": "Events",
        "label.manifest": "Manifest",

        # --- Executive summary metric row labels ---
        "metric.pol_events": "Events (policy-driven, Top-N sum)",
        "metric.user_events": "Events (user Top-N sum)",
        "metric.failed_logins": "Failed logins (Top-N sum)",
        "metric.mandatory_events": "Events (ORA$MANDATORY)",
        "metric.active_policies": "Active audit policies (inventory)",
        "metric.storage_partitions": "Storage partitions",

        "label.cis_control": "CIS Control",
        "label.cis_title": "Title",
        "label.cis_policy": "Policy",
        "label.cis_exists": "Exists",
        "label.cis_enabled": "Enabled",
        "label.cis_verdict": "Verdict",
        "label.cis_custom": "Covered by (Custom)",
        "label.cis_oracle": "Oracle Policies",
        "label.role_target": "Target Role",
        "label.role_grantee": "Grantee",
        "label.role_type": "Type",
        "label.role_path": "Grant Path",
        "label.role_admin": "Admin Option",
        "label.role_flag": "Risk Flag",

        # --- Audit-mode interpretation labels ---
        "audit_mode.pure": "Pure Mode (clean)",
        "audit_mode.pure_intent": "Pure Mode (legacy parameter set, no effect)",
        "audit_mode.pure_contaminated": "Pure Mode (old AUD$ rows present, no active writes)",
        "audit_mode.mixed": "Mixed Mode (report outside tool scope)",
        "audit_mode.unsupported": "Unified Auditing inactive (not supported)",

        # --- Section 1 - mode blockquotes ---
        "mode.mixed_note": (
            "> **Mixed Mode detected** - this report scope is Pure Mode. "
            "Findings below should be read under this assumption; a "
            "complete analysis requires migration to Pure Mode first "
            "(see /oracle-audit skill, Mixed-to-Pure)."
        ),
        "mode.pure_contaminated_note": (
            "> **Pure Mode with legacy data** - no new legacy writes, "
            "but `SYS.AUD$` still contains old rows. Optionally purge with "
            "`DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL(AUDIT_TRAIL_AUD_STD,...)`."
        ),
        "mode.pure_intent_note": (
            "> **Pure Mode, legacy parameter set** - `audit_trail` value "
            "is not `NONE`, but has no effect in Pure Mode. "
            "Recommendation: set `audit_trail = NONE` at next bounce."
        ),
        "mode.unsupported_note": (
            "> **Unified Auditing not active** - this tool scope is not "
            "applicable. Enable Unified Auditing before further analysis."
        ),
        "mode.unknown_note": (
            "> _(audit_mode metadata missing - 01-config.sql may have been "
            "generated before Phase C. Pure Mode assumptions apply implicitly; "
            "verify legacy parameter findings manually.)_"
        ),
        "mode.aud_recent_rows": (
            "> **Note:** `SYS.AUD$` contains {n} rows from "
            "the last 7 days - active Mixed Mode writes? "
            "Check source (Traditional AUDIT statements active?)."
        ),
        "mode.legacy_params_footer": (
            "_Parameters marked `_(legacy)_` are Mixed Mode artefacts. "
            "They have no effect in Pure Mode - findings against them are "
            "false positives (see `docs/ai-analysis-rules.md` Section 2)._"
        ),

        # --- Section 2 - storage verdicts ---
        "storage.verdict_fmt": "**Verdict:** `{label}` - {note}",
        "storage.verdict_misconfig": (
            "AUD$UNIFIED default tablespace is `SYSAUX`. Audit data "
            "and the data dictionary share the same tablespace - "
            "Recommendation: `ALTER TABLE AUDSYS.AUD$UNIFIED MODIFY DEFAULT "
            "ATTRIBUTES TABLESPACE AUDIT_DATA;` (create tablespace `AUDIT_DATA` "
            "first if it does not exist)."
        ),
        "storage.verdict_ok": (
            "Default and all partition tablespaces are set to "
            "`{tbs}`. No action required."
        ),
        "storage.verdict_transient_older": (
            "Default tablespace is `{tbs_default}` (correct), but "
            "older partitions are still in: "
            "`{tbs_older}`. Optional: per partition "
            "`ALTER TABLE AUDSYS.AUD$UNIFIED MOVE PARTITION <name> "
            "TABLESPACE {tbs_default};` - not mandatory (not a finding)."
        ),
        "storage.verdict_transient_current": (
            "Default tablespace was changed to `{tbs_default}`, "
            "but current partition is still in `{tbs_current}`. "
            "Next range partition will be created in `{tbs_default}` "
            "(auto-partitioning). Not a finding."
        ),
        "storage.verdict_empty": (
            "AUD$UNIFIED has no partition yet - the first event "
            "will create a partition in `{tbs_default}`. Not a finding."
        ),
        "storage.row_default": "Default for new partitions",
        "storage.row_current": "Current partition",
        "storage.row_older": "Older partitions",
        "storage.none": "_(none)_",
        "storage.partitions_summary": (
            "Partitions: {n} - Total {rows} rows / {mb} MB."
        ),
        "storage.verdict_unknown": (
            "> _(Tablespace metadata missing - 02-storage.sql may have been "
            "generated before Phase C. Manual verification of tablespace "
            "assignments required.)_"
        ),
        "storage.trail_mgmt": "**Trail Management (Purge)**",
        "storage.purge_job_row": "Purge job (Unified Audit Trail)",
        "storage.last_arch_row": "Last archive timestamp",
        "storage.part_interval_row": "Partition interval",
        "storage.purge_warn_no_job": (
            "> ⚠️ **No purge job configured** - "
            "`AUD$UNIFIED` grows without bound."
        ),
        "storage.purge_warn_no_ts": (
            "> ⚠️ **No `LAST_ARCHIVE_TIMESTAMP` set** - "
            "the purge job will not delete any rows."
        ),
        "vol.ghost_events_note": (
            "> ℹ️ **Historical events from inactive policies ({n}):** "
            "{total} events total. These policies were active when the "
            "events were recorded but are currently not enabled. "
            "No action required."
        ),

        # --- Section 3 - policy inventory ---
        "policy.count": "Policies found: **{n}**.",
        "policy.unique_count": (
            "**{n}** unique policies ({n_custom} custom, "
            "{n_oracle} Oracle-supplied)."
        ),
        "policy.ora_count": "- Oracle-supplied (`ORA_*`): {n}",
        "policy.cust_count": "- Custom policies: {n}",
        "policy.see_appendix": "_Full action list available with `--include-appendix`._",
        "section.03_detail": "3.1 Policy Inventory - Full Action List",
        "section.09_detail": "9.1 Covering Policies - Detail",
        "label.ora": "ORA",
        "label.policy_option": "Option",
        "label.entity": "Entity",
        "label.entity_type": "Type",
        "label.success_short": "S",
        "label.failure_short": "F",
        "label.condition": "Condition",
        "label.cis_controls": "CIS",
        "cis.detail_intro": (
            "Policies covering at least one CIS requirement "
            "(filtered from policy inventory, deduplicated per entity):"
        ),

        # --- Section 6 - privileged activity ---
        "section.06_intro": (
            "Activity of privileged users (SYS, SYSTEM, customer DBA accounts). "
            "V2: also covers BY GRANTED ROLE targets (e.g. C##ODB_ROLE_DBA holders) — "
            "derived dynamically from `AUDIT_UNIFIED_ENABLED_POLICIES`."
        ),

        # --- Section 7 - security signals / off-path ---
        "offpath.ctx_intro": (
            "Audit policies with `SYS_CONTEXT` conditions detected (Scenario A). "
            "All records from these policies are off-path accesses by definition "
            "(the policy fires only when the context flag is FALSE or NULL). "
            "Severity assessment per `docs/ai-analysis-rules.md` Section 2.6."
        ),
        "offpath.ctx_found": (
            "**{n} context attribute(s)** detected in policy conditions:"
        ),
        "offpath.ctx_none": (
            "_No Application Context (SYS_CONTEXT) found in audit policy conditions. "
            "Off-path detection relies exclusively on pattern matching "
            "(Scenario B, Section 7.2.2)._"
        ),
        "offpath.ctx_hint_null": (
            "> **NULL fallback note:** Policy conditions should use "
            "`!= 'TRUE' OR IS NULL` (not `= 'FALSE'`) so that sessions "
            "where the context was not set (trigger failure) are audited "
            "conservatively."
        ),
        "offpath.ctx_label_ctx": "Context",
        "offpath.ctx_label_attr": "Attribute",
        "offpath.ctx_label_policies": "Policies",
        "offpath.pattern_intro": (
            "Host classification from `12_distinct_hosts.csv` using the "
            "configured pattern lists (app / infra / dba). "
            "Hosts with no match = **OFF-PATH**."
        ),
        "offpath.none": (
            "_No OFF-PATH hosts identified - all source hosts "
            "match App/Infra/DBA patterns._"
        ),
        "offpath.found": (
            "**{n} off-path host(s)** - hosts that do not match "
            "any App, Infra, or DBA pattern:"
        ),
        "offpath.hint": (
            "> **Note:** OFF-PATH hosts identified. "
            "Details in Section 7 (Security Signals)."
        ),

        # --- Section 9 - CIS coverage ---
        "cis.fail_count": (
            "> **{n} of {total} CIS requirements not covered** "
            "(FAIL). No active custom policy covers these requirements."
        ),
        "cis.partial_count": (
            "> **{n} CIS requirement(s) only partially covered** "
            "(PARTIAL). Coverage exists but with WHEN condition or "
            "restricted user scope."
        ),
        "cis.warn_count": (
            "> **{n} CIS policy/ies present but disabled** "
            "(WARN). Policies exist but are not active."
        ),
        "cis.all_pass": "> All CIS {cis_range} requirements fully covered (PASS).",
        "cis.coverage_note": (
            "_Coverage determined by action comparison (not policy names). "
            "PARTIAL = policy has WHEN condition or restricted user scope. "
            "Oracle-supplied policies shown for information, do not affect verdict._"
        ),
        "cis.source": "Source: `17_cis_coverage.csv`",

        # --- Section 10 - audit roles ---
        "roles.review_count": (
            "> **{n} entry/entries with elevated risk** "
            "(WARN/REVIEW) - manual review of grantees recommended."
        ),
        "roles.source": "Source: `18_audit_roles.csv`",

        # --- Source / data-origin notes ---
        "note.source_01": "Source: `01-config.csv` (DBMS_AUDIT_MGMT, init parameters, instance)",
        "note.source_02": "Source: `02-storage.csv` (AUD$UNIFIED partitions, tablespace assignments)",
        "note.no_data": "_(no data available)_",
        "note.ai_generated": "> Automatically generated analysis - findings must be verified.",
        "note.policy_ddl_unavailable": (
            "_(Policy DDL unavailable - `sql/16-policy-ddl.csv` missing from bundle "
            "or generated without `AUDIT_ADMIN` privilege. Suggestion skipped.)_"
        ),
        "note.tuning_disclaimer": (
            "> **Note:** Templates are intended as a starting point. "
            "WHEN clauses are policy-specific - review manually and verify "
            "against compliance requirements before applying."
        ),
        "note.csv_missing": "_({fname} not in bundle)_",
        "note.offpath_skipped": (
            "_(Off-path analysis skipped - 12_distinct_hosts missing)_"
        ),
        "note.hosts_unclassifiable": (
            "_(Hosts cannot be classified - 12_distinct_hosts missing)_"
        ),
        "note.csv_missing_cis": (
            "> _(17_cis_coverage.csv missing from bundle - "
            "SQL/17-cis-coverage.sql was not executed or is "
            "not included in this bundle.)_"
        ),
        "note.cis_no_data": "> _(No CIS coverage data available.)_",
        "note.csv_missing_roles": (
            "> _(18_audit_roles.csv missing from bundle - "
            "SQL/18-audit-roles.sql was not executed or is "
            "not included in this bundle.)_"
        ),
        "note.roles_no_data": "> _(No audit roles data available.)_",

        # --- Section 8.1 specific ---
        "tuning.intro": (
            "Top noise candidates (high-volume combinations of Policy / User / "
            "Action / Program). Each candidate is followed by the current policy DDL "
            "and suggested WHEN clause extensions. Suggestions are condition "
            "expressions with a ready statement - apply manually via "
            "`ALTER AUDIT POLICY ... CONDITION '...' EVALUATE PER ...;` "
            "(per ai-analysis-rules.md Section 4)."
        ),
        "tuning.csv_missing": "_(15-noise-candidates.csv not in bundle)_",
        "tuning.no_candidates": "_No noise candidates - no tuning recommendation._",
        "tuning.candidate_header": "Candidate {n}",
        "tuning.observed_combo": "Observed combination",
        "tuning.current_ddl_label": "Current policy DDL (DBMS_METADATA.GET_DDL)",
        "tuning.existing_when": "Existing WHEN clause",
        "tuning.no_existing_when": "_(no existing WHEN clause)_",
        "tuning.suggestion_header": "Candidate {n} - Option {v}: {label}",
        "tuning.suppress_user": "Exclude user {user} from {policy}",
        "tuning.suppress_program": "Exclude program {program} from {policy}",
        "tuning.suppress_combo": "Exclude combination {user}/{program} from {policy}",
        "tuning.no_template": "No automatic template derivable for {policy}",
        "tuning.apply_instructions": "How to apply (manual)",
        "tuning.apply_template": (
            "Extend the condition of `{policy}` with the expression shown above: "
            "`ALTER AUDIT POLICY ... CONDITION` replaces the whole condition, so "
            "the statement carries `(existing) AND (new)`. "
            "To undo: `ALTER AUDIT POLICY {policy} CONDITION DROP;` removes the "
            "condition entirely (caution: the policy then audits everything again)."
        ),
        "tuning.alter_label": "Statement",
        "tuning.eval_unknown": (
            "> **Note:** the policy's `EVALUATE PER` is unknown (no DDL in the "
            "bundle) - `PER STATEMENT` is assumed. Check against "
            "`AUDIT_UNIFIED_POLICIES.CONDITION_EVAL_OPT` before applying."
        ),
        "tuning.rationale_user": (
            "Filter events from user `{user}`. Applicable when "
            "`{user}` is a deterministic service account and its "
            "actions may be excluded from the audit scope "
            "(compliance review required)."
        ),
        "tuning.rationale_program": (
            "Filter events from client program `{program}`. "
            "Useful for automated monitoring or backup tools "
            "with high activity volume."
        ),
        "tuning.rationale_combo": (
            "Tightest suppression: only the exact combination "
            "`{user}` / `{program}` is excluded. Other users with "
            "the same program, and `{user}` with other programs, "
            "continue to be audited."
        ),
        "tuning.rationale_no_template": (
            "Neither `dbusername` nor `client_program_name` provide "
            "an unambiguous suppression heuristic. Manual analysis "
            "of action `{action}` required."
        ),

        # --- F1: 7.2.1 Context-Policy event list ---
        "offpath.ctx_events_header": "Events under these Context Policies (Top-N, from 05_policy_user_action.csv)",
        "offpath.ctx_events_none": "_(no events under these policies in the time window)_",
        "label.user": "User",
        "label.action": "Action",
        "label.return_code_short": "RC",

        # --- F2: 7.2.2 user column ---
        "label.users": "Users",

        # --- F3: AI section headers (language-aware) ---
        "ai.section_title": "12. AI-Findings (Claude)",
        "ai.generated_line": "> Generated: `{ts}` | Model: `{model}`  ",
        "ai.disclaimer": "> Automatically generated analysis - findings require verification.",
        "ai.standalone_title": "# AI-Findings - Audit Trail Analysis",
        "ai.standalone_generated": "Generated",
        "ai.standalone_model": "Model",
        "ai.standalone_dbsid": "DBSID",
        "ai.footer": "_Generated by `audit_report.py` v{version} via Claude API_",
        "ai.fp_section_note": "  incl. {n} FP suspect(s) in Section 13",

        # --- F4: Exec summary AI placeholder ---
        "metric.ai_findings": "AI Analysis",
        "metric.ai_pending": "pending (use --ai flag)",
        "metric.ai_done": "Section 12 - {n} finding(s)",

        # --- F5: Uncovered users ---
        "section.07_3_uncovered": "7.3 Principals without Non-Logon Policy Coverage",
        "metric.uncovered_users": "Principals without policy coverage",
        "uncovered.all_users_note": (
            "_ALL USERS policy with non-logon actions is active - "
            "all principals are considered covered._"
        ),
        "uncovered.none": "_All principals are covered by non-logon audit policies._",
        "uncovered.found": "**{n} principal(s)** without non-logon policy coverage (P1=direct, P2=via role):",
        "uncovered.intro": (
            "Principals (user accounts and roles from `DBA_USERS` / `DBA_ROLES`, "
            "non-Oracle-supplied, account status OPEN) not covered by any "
            "currently active non-logon audit policy. "
            "P1 = direct BY USER binding; "
            "P2 = via BY GRANTED ROLE (depth 1, direct grants only)."
        ),
        "uncovered.depth_note": (
            "_Note: indirect role chains (role -> role -> user) are not traversed. "
            "For full coverage verification, check `SESSION_ROLES` "
            "in the context of each specific user._"
        ),
        "uncovered.source": "Source: `21_uncovered_users.csv`",
        "uncovered.csv_missing": "_(21_uncovered_users.csv not in bundle)_",
        "label.principal": "Principal",
        "label.principal_type": "Type",
        "label.covered_direct": "P1 (Direct)",
        "label.covered_role": "P2 (Via Role)",

        # --- F7: Blind-Spot report (23/24) ---
        "section.07_4_blind_spot": "7.4 Blind-Spot Analysis (Audit Coverage)",
        "metric.blind_spots": "Users without audit coverage (blind spots)",
        "blind_spot.intro": (
            "Checks whether each database user is covered by at least one active "
            "customer-controlled policy with non-logon actions. Evaluates all three "
            "Oracle assignment forms: BY USER (direct), BY GRANTED ROLE "
            "(transitive, including PUBLIC), and EXCEPT USER. Oracle-supplied policies "
            "(e.g. ORA_SECURECONFIG) are reported separately but do not count toward "
            "customer coverage. BLIND_SPOT = no customer policy protection; "
            "EXCLUDED_EXCEPT = deliberate exemption, not a gap."
        ),
        "blind_spot.none": "_No blind spots found - all users are covered by at least one customer policy._",
        "blind_spot.found": (
            "**{n} actionable blind spot(s)** - customer accounts with no "
            "customer policy that can still log in:"
        ),
        "blind_spot.csv_missing": "_(23_blind_spot_pdb.csv / 24_blind_spot_cdb.csv not in bundle)_",
        "blind_spot.except_note": (
            "**EXCLUDED_EXCEPT** - {n} deliberate exemption(s), not a coverage "
            "gap. Grouped by the policy they are excepted from:"
        ),
        "metric.blind_spots_value": "{total} (actionable: {actionable})",
        "blind_spot.sc_users": "Users (rows) analysed",
        "blind_spot.sc_customer": "of which customer accounts",
        "blind_spot.sc_oracle": "of which oracle-maintained",
        "blind_spot.sc_covered": "Customer accounts with a customer policy",
        "blind_spot.sc_except": "Deliberate exemptions (EXCLUDED_EXCEPT)",
        "blind_spot.sc_blind": "Blind spots (total)",
        "blind_spot.sc_actionable": "Blind spots actionable",
        "blind_spot.container_intro": (
            "**Container matrix** - one line per open container. "
            "`ACTIONABLE` = blind spots on customer accounts that can still "
            "log in. A container with many blind spots and no enabled "
            "customer policy is the finding itself, not the individual users."
        ),
        "blind_spot.container_note": (
            "_Note: `CONTAINERS()` returns **open** containers only. A PDB in "
            "`MOUNTED` state is absent from this matrix - its absence does not "
            "mean \"clean\". Cross-check with "
            "`SELECT con_id, name, open_mode FROM v$pdbs;`_"
        ),
        "blind_spot.matrix_intro": (
            "**Coverage matrix** - account class x login capability x coverage "
            "status. The best coverage path always wins, so the columns are "
            "disjoint and add up to the row total."
        ),
        "blind_spot.matrix_note": (
            "_`LOGIN` = can this account still log in (`account_status` does "
            "not contain `LOCKED`). A blind spot on a locked account is "
            "housekeeping, not exposure._"
        ),
        "blind_spot.class_customer": "Customer",
        "blind_spot.class_oracle": "Oracle",
        "blind_spot.login_yes": "yes",
        "blind_spot.login_no": "no",
        "blind_spot.col_class": "Class",
        "blind_spot.col_login": "Login",
        "blind_spot.col_covered": "Covered",
        "blind_spot.col_except": "Except",
        "blind_spot.col_blind": "Blind",
        "blind_spot.col_actionable": "Actionable",
        "blind_spot.none_actionable": (
            "_{n} blind spot(s) exist, but none are actionable - all of them "
            "are locked or oracle-maintained accounts._"
        ),
        "blind_spot.truncated": (
            "_{shown} shown; **{n} further row(s) suppressed by `--top-n`.** "
            "Full list: `23_blind_spot_pdb.csv` / `24_blind_spot_cdb.csv` in "
            "the bundle, column `actionable = Y`._"
        ),
        "blind_spot.rest_note": (
            "_In addition, **{n} further blind spot(s)** exist that are not "
            "listed here: locked and/or oracle-maintained accounts. They are "
            "housekeeping rather than acute exposure - see the CSV with "
            "`coverage_status = BLIND_SPOT` and `actionable = N`._"
        ),
        "blind_spot.and_more": " (+{n} more)",
        # --- Block D: name-pattern grouping ---
        "blind_spot.groups_intro": (
            "**Grouped by name pattern** (actionable blind spots only, "
            "{n} or more members). A group is one finding with one remedy - a "
            "policy for the pattern, or one decision to exempt it. The members "
            "are listed individually in the table above."
        ),
        "blind_spot.groups_note": (
            "_Pattern detection is deliberately conservative: only a trailing "
            "run of digits is collapsed to `*`, and only for a stem of at "
            "least 4 characters. Everything else stays ungrouped - too coarse "
            "a pattern would hide a single finding inside a group._"
        ),
        "blind_spot.groups_pseudonymised": (
            "_Name-pattern grouping skipped: the principals in this bundle are "
            "pseudonymised (`DBUSER_nnn`). Patterns such as `APP_DEV_*` no "
            "longer exist there - every principal would collapse into a single "
            "catch-all group. For grouping, run "
            "`sql/standalone/blind-spot-pdb.sql` or `blind-spot-cdb.sql` "
            "directly on the database system, where the real names are "
            "available._"
        ),
        "blind_spot.ungrouped": "(ungrouped)",
        "blind_spot.col_pattern": "Pattern",
        "blind_spot.col_members": "Members",
        "blind_spot.col_pdbs": "PDBs",
        "blind_spot.col_example": "Example",

        # --- F8: Policy effectiveness (25/26) ---
        "section.07_5_policy_eff": "7.5 Policy Effectiveness (does the policy reach anybody?)",
        "policy_eff.intro": (
            "The reverse view of 7.4. Section 7.4 walks the users and reports "
            "the ones nobody covers; this one walks the policy enablements and "
            "reports the ones that **reach nobody**. A policy naming a dropped "
            "user, or a role without grantees, looks correct in "
            "`AUDIT_UNIFIED_ENABLED_POLICIES` and audits nothing. Section 7.4 "
            "cannot surface that: a policy contributing no coverage is "
            "indistinguishable from a policy that was never meant to. One row "
            "per policy x enablement form x entity - a policy routinely has "
            "several, e.g. `BY GRANTED ROLE` plus an additional `BY USER SYS`."
        ),
        "policy_eff.none": (
            "_All {n} enablement row(s) of the customer policies resolve and "
            "reach at least one account - no dead policy._"
        ),
        "policy_eff.found": (
            "**{n} of {total} enablement row(s) reach nobody.** These policies "
            "are enabled, look correctly configured, and audit nothing:"
        ),
        "policy_eff.verdict_legend": (
            "_`ENTITY_MISSING` - the named user or role does not exist "
            "(dropped, renamed, typo). `ROLE_NO_GRANTEES` - the role exists but "
            "no account holds it (transitively, PUBLIC included). `NO_USERS` - "
            "resolves but reaches no account._"
        ),
        "policy_eff.exclusion_dead_note": (
            "_In addition {n} `EXCLUSION_DEAD`: an `EXCEPT` clause names a "
            "non-existent user. Not a coverage gap, but a marker that the "
            "policy has drifted from reality._"
        ),
        "policy_eff.truncated": (
            "_**{n} further row(s) suppressed by `--top-n`.** Full list: "
            "`25_policy_effectiveness.csv` / "
            "`26_policy_effectiveness_cdb.csv` in the bundle._"
        ),
        "policy_eff.csv_missing": (
            "_(25_policy_effectiveness.csv / 26_policy_effectiveness_cdb.csv "
            "not in bundle - collected with an older tool version.)_"
        ),
        "policy_eff.col_verdict": "Verdict",
        "policy_eff.col_option": "Enablement",
        "policy_eff.col_entity": "Entity",
        "policy_eff.col_entity_type": "Type",
        "policy_eff.source_pdb": "Source: `25_policy_effectiveness.csv`",
        "policy_eff.source_cdb": "Source: `26_policy_effectiveness_cdb.csv`",
        "section.07_6_noise_sig": "7.6 Noise Signatures (what a report-side filter would hide)",
        "noise_sig.intro": (
            "The query counts trail records that match the report-side "
            "filters N1-N3. Nothing is filtered: the other sections and the "
            "trail stay complete. The table shows what a filter in the report "
            "or the SIEM ingest would hide. N1 = internal grants from `SYS` "
            "to `SYS` on redefinition, statistics and Data Pump temp objects; "
            "N2 = Oracle Text internals (`DR$`, `DR#`, ...) in a schema that "
            "owns a `CTXSYS` index; N3 = maintenance of the optimizer, AWR "
            "and advisor repository by `SYS`."
        ),
        "noise_sig.none": (
            "No records on N1-N3, the never-filter list or the `DR$` alarm "
            "in the analysis window."
        ),
        "noise_sig.alarm": (
            "**Alarm N2-ALARM: {n} events** on `DR$`/`DR#` objects in a "
            "schema without an Oracle Text index (`SYS`/`AUDSYS` included). "
            "This is not noise but a finding - check object name, actor and "
            "time in the trail. Benign cause: a text index that was dropped "
            "within the window."
        ),
        "noise_sig.legend": (
            "_Filterable = `YES` only for N1-N3 with `RETURN_CODE = 0`. A "
            "failed statement with the same signature stays visible "
            "(possible probe). `NEVER` = never-filter list (the trail itself, "
            "`USER$`, privilege, link, password and TDE catalogs, `MLOG$_%`, "
            "`AQ$%`) - never filter these, even if a rule technically "
            "matches. No filter on a name alone (`%$%`): it hides the "
            "never-filter list and is bypassed by choosing an object name._"
        ),
        "noise_sig.truncated": (
            "_{n} more rows. Full list: `27_noise_signatures.csv` in the "
            "bundle._"
        ),
        "noise_sig.csv_missing": (
            "_(27_noise_signatures.csv not in the bundle - collect the bundle "
            "with ora-db-audit 1.11.0 or later.)_"
        ),
        "noise_sig.col_rule": "Rule",
        "noise_sig.col_schema": "Schema",
        "noise_sig.col_events": "Events",
        "noise_sig.col_filterable": "of which filterable",
        "noise_sig.col_filterable_flag": "Filterable",
        "noise_sig.col_rc": "Return Code",
        "noise_sig.col_objects": "Objects",
        "noise_sig.col_first": "First Event (UTC)",
        "noise_sig.col_last": "Last Event (UTC)",
        "noise_sig.source": "Source: `27_noise_signatures.csv`",
        "blind_spot.source_pdb": "Source: `23_blind_spot_pdb.csv`",
        "blind_spot.source_cdb": "Source: `24_blind_spot_cdb.csv`",
        "label.coverage_status": "Coverage Status",
        "label.count": "Count",
        "label.pdb_name": "PDB",
        "label.oracle_maintained": "Oracle-Maintained",
        "label.account_status": "Account Status",
        "label.ora_supplied_cover": "Oracle-Supplied Cover",
        "label.excepted_policies": "Excepted Policies",

        # --- F6a: Policy DDL section (custom only) ---
        "section.11_policy_ddl": "11. Policy Definitions (Custom)",
        "policy_ddl.section_intro": (
            "DDL definitions of all custom audit policies from "
            "`DBMS_METADATA.GET_DDL`. Oracle-supplied policies are excluded. "
            "Serves as reference for policy analysis and modification suggestions."
        ),
        "policy_ddl.none": (
            "_No custom policy DDL available - "
            "`16_policy_ddl.csv` missing or generated without `AUDIT_ADMIN` privilege._"
        ),
        "policy_ddl.source": "Source: `16_policy_ddl.csv` (DBMS_METADATA.GET_DDL)",

        # --- V2 alignment (G-05 to G-11) ---

        # G-05: Adhoc-Policy-Detection (Section 3)
        "policy.adhoc_warn": (
            "> ⚠️ **ACTIONS-ALL policy active: {policies}** - "
            "This policy/these policies audit all actions (unrestricted scope). "
            "Typical use: incident investigation. After the investigation, "
            "disable with `NOAUDIT POLICY <name>` to limit trail volume."
        ),

        # N-04: ISDBA exclusion in OFFPATH (FP-005, Section 7)
        "offpath.isdba_exclusion_note": (
            "> ℹ️ **ISDBA sessions excluded from off-path records:** "
            "`ODB_LOC_APP_OFFPATH_V2` explicitly excludes SYSDBA connections "
            "(`ISDBA = TRUE`) via WHEN clause. SYS DML is captured instead by "
            "`ODB_LOC_PRIV_DBA_ALL_V2`. Absence of SYS DML in off-path records is expected."
        ),

        # G-08: 26ai DDL actions note (Section 9)
        "cis.26ai_ddl_note": (
            "> ℹ️ **Oracle 26ai-specific DDL actions:** `ODB_LOC_DDL_ALL_V2` "
            "includes actions that only exist on Oracle 26ai: "
            "`MLE MODULE`, `MLE ENV`, `DOMAIN`, `PROPERTY GRAPH`. "
            "On Oracle 19c these are skipped at deployment time "
            "(ORA-46351). CIS {cis_ddl} coverage applies regardless of "
            "the installed DB version."
        ),

        # G-09: Off-path V2 cross-reference note (Section 7.2)
        "offpath.v2_crossref_note": (
            "> ℹ️ **V2 off-path detection active:** An OFFPATH policy with "
            "a `SYS_CONTEXT` WHEN condition is deployed. "
            "Records in `UNIFIED_AUDIT_TRAIL` tagged to this policy are "
            "off-path by definition (WHEN fired = context flag FALSE/NULL). "
            "Scenario A (Application Context, 7.2.1) shows policy-tagged events. "
            "Scenario B (pattern-based, 7.2.2) is an independent, "
            "context-free fallback - both views are complementary."
        ),

        # G-04 + G-10: Section 6 subsections
        "section.06_1_priv": "6.1 Privileged User Activity",
        "section.06_2_crit_pkg": "6.2 Critical Packages - CIS {cis_pkg} (ODB_LOC_CRIT_PKG_V2)",
        "section.06_3_dev": "6.3 Developer Activity (BY-USER Policy Bindings)",
        "section.06_2_intro": (
            "EXECUTE events on the critical SYS packages of CIS Benchmark {cis_pkg} "
            "(scope: `ODB_LOC_CRIT_PKG_V2`). Shows who executed which "
            "security-critical package, when, and from where."
        ),
        "section.06_3_intro": (
            "Custom audit policies with BY-USER binding (excluding SYS/SYSTEM/standard accounts). "
            "Indicates whether a developer audit policy (`ODB_LOC_DEV_ALL_V2` or equivalent) "
            "is active and correctly bound."
        ),
        "pkg.no_events": (
            "_No EXECUTE events on critical SYS packages in the analysis window._"
        ),
        "pkg.policy_missing_note": (
            "> ℹ️ **Note:** No active policy with `CRIT_PKG` in the name found. "
            "Events may come from `ORA$MANDATORY` only (DBMS_FGA, DBMS_AUDIT_MGMT). "
            "Deploy and enable `ODB_LOC_CRIT_PKG_V2` for full CIS {cis_pkg} coverage."
        ),
        "dev.policies_found": (
            "**{n} BY-USER policy binding(s)** for non-standard accounts active:"
        ),
        "dev.hint": (
            "_Note: Developer audit events appear in Section 4 "
            "(policy volume) under the respective policy. "
            "No separate developer report in this tool - "
            "filter `05_policy_user_action.csv` for detailed analysis._"
        ),
        "dev.none_found": (
            "_No BY-USER policy bindings for non-standard accounts. "
            "Either no developer audit is configured or "
            "developer accounts match standard-account patterns._"
        ),
    },
}


def t(key: str, lang: str = DEFAULT_LANGUAGE, **kwargs: Any) -> str:
    """Look up a message by key and language; apply str.format(**kwargs).

    Returns the looked-up message after str.format substitution. If the key
    is missing in the target language, falls back to DEFAULT_LANGUAGE. If
    still missing, returns the key itself in angle brackets (so missing
    keys are visible at runtime rather than crashing the report).
    """
    if lang not in MESSAGES:
        lang = DEFAULT_LANGUAGE
    catalog = MESSAGES[lang]
    if key not in catalog and lang != DEFAULT_LANGUAGE:
        catalog = MESSAGES[DEFAULT_LANGUAGE]
    value = catalog.get(key, f"<missing:{key}>")
    if kwargs:
        try:
            return value.format(**kwargs)
        except (KeyError, IndexError) as exc:
            return f"{value} <format-error:{exc}>"
    return value


def validate_catalog(lang: str = DEFAULT_LANGUAGE) -> List[str]:
    """Return a list of message keys that are missing in `lang` compared to
    DEFAULT_LANGUAGE. Used by tests + CI to detect translation drift once
    a second language is added.
    """
    if lang == DEFAULT_LANGUAGE:
        return []
    if lang not in MESSAGES:
        return list(MESSAGES[DEFAULT_LANGUAGE].keys())
    target = set(MESSAGES[lang].keys())
    source = set(MESSAGES[DEFAULT_LANGUAGE].keys())
    return sorted(source - target)
