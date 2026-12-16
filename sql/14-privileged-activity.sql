-- SPDX-License-Identifier: Apache-2.0
-- -----------------------------------------------------------------------------
-- Name......: 14-privileged-activity.sql
-- Purpose...: Privileged-user activity (SYS, SYSTEM, SYSDBA, AUDIT_ADMIN
--             etc). Compliance requirement (CIS, PCI-DSS) - privileged
--             actions must be fully traceable and visible.
--             V2: also captures role-based DBA audit targets (BY GRANTED ROLE).
--             Any user appearing in AUDIT_UNIFIED_ENABLED_POLICIES with
--             entity_type = 'ROLE' and whose role is tracked in DBA_ROLE_PRIVS
--             is included dynamically - covers C##ODB_ROLE_DBA holders and
--             any other customer-specific DBA role used in audit policy bindings.
-- Pattern...: Filtered multi-dimension aggregate.
-- Notes.....: Privileged USERNAMES stay KEEP (visible) per compliance.
--             Object schema/name still PSEUDO (customer data).
-- -----------------------------------------------------------------------------

SPOOL &LOGDIR./14_privileged_activity.csv

PROMPT # query: privileged_activity
PROMPT # query_id: 14
PROMPT # dbsid: &DBSID
PROMPT # pdb: &PDB_NAME
PROMPT # generated: &GENERATED_ISO
PROMPT # cis_controls: 5.5
PROMPT # date_range_days: &days
PROMPT # top_n: &top_n
PROMPT # schema: dbusername=KEEP|action_name=KEEP|object_schema=PSEUDO:SCHEMA|object_name=PSEUDO:OBJECT|return_code=KEEP|events=COUNT|distinct_hosts=COUNT|first_seen=TIMESTAMP|last_seen=TIMESTAMP

SET MARKUP CSV ON DELIMITER '|' QUOTE OFF

SELECT
    dbusername                                                   AS "dbusername",
    NVL(action_name, '(null)')                                   AS "action_name",
    NVL(object_schema, '')                                       AS "object_schema",
    NVL(object_name, '')                                         AS "object_name",
    return_code                                                  AS "return_code",
    COUNT(*)                                                     AS "events",
    COUNT(DISTINCT userhost)                                     AS "distinct_hosts",
    TO_CHAR(MIN(event_timestamp_utc), 'YYYY-MM-DD HH24:MI:SS')   AS "first_seen",
    TO_CHAR(MAX(event_timestamp_utc), 'YYYY-MM-DD HH24:MI:SS')   AS "last_seen"
FROM unified_audit_trail
WHERE event_timestamp_utc >= SYSTIMESTAMP - NUMTODSINTERVAL(TO_NUMBER('&days'), 'DAY')
  AND dbid = con_id_to_dbid(SYS_CONTEXT('USERENV','CON_ID'))
  AND (
        -- Standard Oracle privileged accounts
        dbusername IN ('SYS', 'SYSTEM', 'AUDIT_VIEWER', 'AUDIT_ADMIN',
                       'SYSBACKUP', 'SYSDG', 'SYSKM', 'SYSRAC',
                       'DBSNMP', 'AUDSYS')
        -- V2: role-based DBA audit targets (BY GRANTED ROLE bindings).
        -- Covers C##ODB_ROLE_DBA holders and any other customer DBA role
        -- referenced in enabled audit policies (depth=1, direct grants only).
        OR dbusername IN (
               SELECT DISTINCT r.grantee
               FROM   audit_unified_enabled_policies e
               JOIN   dba_role_privs r
                      ON  UPPER(r.granted_role) = UPPER(e.entity_name)
               WHERE  UPPER(e.entity_type) = 'ROLE'
                 -- ORACLE_SUPPLIED lives in AUDIT_UNIFIED_POLICIES, not
                 -- in AUDIT_UNIFIED_ENABLED_POLICIES (ORA-00904).
                 AND  e.policy_name NOT IN (
                          SELECT p.policy_name
                          FROM   audit_unified_policies p
                          WHERE  p.oracle_supplied = 'YES')
           )
      )
GROUP BY dbusername, action_name, object_schema, object_name, return_code
ORDER BY 6 DESC
FETCH FIRST TO_NUMBER('&top_n') ROWS ONLY;

SET MARKUP CSV OFF
SPOOL OFF
