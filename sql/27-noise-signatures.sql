-- SPDX-License-Identifier: Apache-2.0
-- -----------------------------------------------------------------------------
-- OraDBA - Oracle Database Infrastructure and Security, 5630 Muri, Switzerland
-- -----------------------------------------------------------------------------
-- Name......: 27-noise-signatures.sql
-- Author....: Stefan Oehrli (oes) stefan.oehrli@oradba.ch
-- Date......: 2026.12.15
-- Revision..: 0.1.0
-- Purpose...: Count trail records that match the report-side noise
--             signatures N1-N3, the never-filter list and the DR$ alarm.
--             Nothing is filtered here - the query shows what a filter in
--             the evaluation (report, SIEM ingest) would hide, so the
--             filter stays documented instead of silent.
-- Pattern...: One CTE classifies every candidate record into exactly one
--             rule (first match wins, never-filter first), then aggregates
--             per rule, schema, action and return code.
-- Rules.....: N1       GRANT by SYS on a SYS object named ORA_TEMP_%, ET$% or
--                      SYS_MTABLE_% with SYS as grantee in the SQL text
--                      (DBMS_REDEFINITION, DBMS_STATS, Data Pump internals)
--             N2       DDL on Oracle Text internals (DR$, DR#, SYS_IOT_TOP_,
--                      SYS_IL, SYS_LOB) in a schema that owns a CTXSYS domain
--                      index
--             N2-ALARM DR$/DR# object in a schema WITHOUT a CTXSYS index
--                      (SYS and AUDSYS included) - a finding, not noise
--             N3       SYS maintenance of the optimizer / AWR / advisor
--                      repository in SYS (WRI$_, WRH$_, WRM$_,
--                      STATS_ADVISOR_)
--             NEVER    any action on the never-filter list: AUDSYS.AUD$UNIFIED,
--                      SYS.AUD$, FGA_LOG$, USER$, SYSAUTH$, OBJAUTH$, DEFROLE$,
--                      LINK$, PROFILE$, USER_HISTORY$, ENC$, all MLOG$_% and
--                      AQ$% - must never be filtered
-- Notes.....: filterable = YES only for N1-N3 with RETURN_CODE = 0. A failed
--             statement with the same signature stays visible (probe).
--             A filter on an object name alone ("%$%") is not offered:
--             it hides the never-filter list and is bypassed by naming.
--             Needs SELECT on DBA_INDEXES (N2 schema list).
-- License...: Apache License Version 2.0
-- -----------------------------------------------------------------------------

SPOOL &LOGDIR./27_noise_signatures.csv

PROMPT # query: noise_signatures
PROMPT # query_id: 27
PROMPT # dbsid: &DBSID
PROMPT # pdb: &PDB_NAME
PROMPT # generated: &GENERATED_ISO
PROMPT # cis_controls:
PROMPT # date_range_days: &days
PROMPT # sampled: &sampled
PROMPT # rules: N1,N2,N2-ALARM,N3,NEVER
PROMPT # schema: rule=KEEP|object_schema=PSEUDO:SCHEMA|action_name=KEEP|return_code=KEEP|filterable=KEEP|events=COUNT|distinct_objects=COUNT|first_seen=TIMESTAMP|last_seen=TIMESTAMP

SET MARKUP CSV ON DELIMITER '|' QUOTE OFF

WITH
-- Schemas that own an Oracle Text index - the only place where DR$
-- objects are Oracle internals.
text_schemas AS (
    SELECT DISTINCT owner
    FROM   dba_indexes
    WHERE  ityp_owner = 'CTXSYS'
),
-- Candidate records: name prefilter keeps the scan narrow.
cand AS (
    SELECT
        t.event_timestamp_utc,
        t.dbusername,
        t.object_schema,
        t.object_name,
        t.action_name,
        t.return_code,
        t.sql_text
    FROM unified_audit_trail t
    WHERE t.event_timestamp_utc >= SYSTIMESTAMP - NUMTODSINTERVAL(TO_NUMBER('&days'), 'DAY')
      AND t.dbid = con_id_to_dbid(SYS_CONTEXT('USERENV','CON_ID'))
      AND t.object_name IS NOT NULL
      AND (   t.object_name LIKE 'ORA\_TEMP\_%'      ESCAPE '\'
           OR t.object_name LIKE 'ET$%'
           OR t.object_name LIKE 'SYS\_MTABLE\_%'    ESCAPE '\'
           OR t.object_name LIKE 'DR$%'
           OR t.object_name LIKE 'DR#%'
           OR t.object_name LIKE 'SYS\_IOT\_TOP\_%'  ESCAPE '\'
           OR t.object_name LIKE 'SYS\_IL%'          ESCAPE '\'
           OR t.object_name LIKE 'SYS\_LOB%'         ESCAPE '\'
           OR t.object_name LIKE 'WRI$\_%'           ESCAPE '\'
           OR t.object_name LIKE 'WRH$\_%'           ESCAPE '\'
           OR t.object_name LIKE 'WRM$\_%'           ESCAPE '\'
           OR t.object_name LIKE 'STATS\_ADVISOR\_%' ESCAPE '\'
           OR t.object_name LIKE 'MLOG$\_%'          ESCAPE '\'
           OR t.object_name LIKE 'AQ$%'
           OR t.object_name IN ('AUD$UNIFIED', 'AUD$', 'FGA_LOG$', 'USER$',
                                'SYSAUTH$', 'OBJAUTH$', 'DEFROLE$', 'LINK$',
                                'PROFILE$', 'USER_HISTORY$', 'ENC$'))
      &SAMPLE_WHERE
),
classified AS (
    SELECT
        c.*,
        CASE
            -- Never-filter list first: wins over every rule.
            WHEN (c.object_schema = 'AUDSYS' AND c.object_name = 'AUD$UNIFIED')
              OR (c.object_schema = 'SYS'
                  AND c.object_name IN ('AUD$', 'FGA_LOG$', 'USER$', 'SYSAUTH$',
                                        'OBJAUTH$', 'DEFROLE$', 'LINK$', 'PROFILE$',
                                        'USER_HISTORY$', 'ENC$'))
              OR c.object_name LIKE 'MLOG$\_%' ESCAPE '\'
              OR c.object_name LIKE 'AQ$%'
                THEN 'NEVER'
            WHEN c.action_name IN ('GRANT', 'GRANT OBJECT')
             AND c.dbusername    = 'SYS'
             AND c.object_schema = 'SYS'
             AND (   c.object_name LIKE 'ORA\_TEMP\_%'   ESCAPE '\'
                  OR c.object_name LIKE 'ET$%'
                  OR c.object_name LIKE 'SYS\_MTABLE\_%' ESCAPE '\')
             AND REGEXP_LIKE(c.sql_text, 'TO\s+"?SYS"?\s*;?\s*$', 'i')
                THEN 'N1'
            WHEN (c.object_name LIKE 'DR$%' OR c.object_name LIKE 'DR#%')
             AND c.object_schema <> 'CTXSYS'
             AND NOT EXISTS (SELECT 1 FROM text_schemas s WHERE s.owner = c.object_schema)
                THEN 'N2-ALARM'
            WHEN c.action_name IN ('CREATE INDEX', 'DROP INDEX',
                                   'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE',
                                   'TRUNCATE TABLE', 'CREATE VIEW', 'DROP VIEW')
             AND EXISTS (SELECT 1 FROM text_schemas s WHERE s.owner = c.object_schema)
             AND (   c.object_name LIKE 'DR$%'
                  OR c.object_name LIKE 'DR#%'
                  OR c.object_name LIKE 'SYS\_IOT\_TOP\_%' ESCAPE '\'
                  OR c.object_name LIKE 'SYS\_IL%'         ESCAPE '\'
                  OR c.object_name LIKE 'SYS\_LOB%'        ESCAPE '\')
                THEN 'N2'
            WHEN c.action_name IN ('TRUNCATE TABLE', 'DELETE', 'INSERT',
                                   'CREATE TABLE', 'DROP TABLE')
             AND c.dbusername    = 'SYS'
             AND c.object_schema = 'SYS'
             AND (   c.object_name LIKE 'WRI$\_%'           ESCAPE '\'
                  OR c.object_name LIKE 'WRH$\_%'           ESCAPE '\'
                  OR c.object_name LIKE 'WRM$\_%'           ESCAPE '\'
                  OR c.object_name LIKE 'STATS\_ADVISOR\_%' ESCAPE '\')
                THEN 'N3'
        END AS rule_id
    FROM cand c
)
SELECT
    rule_id                                                      AS "rule",
    NVL(object_schema, '(null)')                                 AS "object_schema",
    NVL(action_name, '(null)')                                   AS "action_name",
    return_code                                                  AS "return_code",
    CASE
        WHEN rule_id IN ('N1', 'N2', 'N3') AND return_code = 0 THEN 'YES'
        ELSE 'NO'
    END                                                          AS "filterable",
    COUNT(*)                                                     AS "events",
    COUNT(DISTINCT object_name)                                  AS "distinct_objects",
    TO_CHAR(MIN(event_timestamp_utc), 'YYYY-MM-DD HH24:MI:SS')   AS "first_seen",
    TO_CHAR(MAX(event_timestamp_utc), 'YYYY-MM-DD HH24:MI:SS')   AS "last_seen"
FROM classified
WHERE rule_id IS NOT NULL
GROUP BY rule_id, object_schema, action_name, return_code
ORDER BY CASE rule_id WHEN 'N2-ALARM' THEN 0 WHEN 'NEVER' THEN 1 ELSE 2 END,
         rule_id, 6 DESC;

SET MARKUP CSV OFF
SPOOL OFF
