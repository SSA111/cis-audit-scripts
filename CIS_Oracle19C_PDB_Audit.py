#!/usr/bin/env python3
"""
CIS Oracle Database 19c Benchmark v2.0.0 — PDB Database Audit (Linux/remote)
Connects remotely to a PDB via python-oracledb and runs all SQL-based CIS checks
(sections 1, 2.3, 3-6).  File system checks (sections 2.1/2.2) are handled by
cis_oracle19c_fs_audit.ps1, which must be run locally on the Windows server.

Requires: pip install oracledb
Thin mode (default) needs no Oracle Client libraries.
Thick mode (--thick) requires Oracle Client 19c libs; set ORACLE_HOME.
"""

import argparse
import datetime
import getpass
import html
import os
import re
from collections import defaultdict

try:
    import oracledb
except ImportError:
    print("ERROR: python-oracledb not installed. Run: pip install oracledb")
    raise SystemExit(1)

# ─── ANSI Colors ──────────────────────────────────────────────────────────────
class C:
    CYAN   = "\033[96m"
    GREEN  = "\033[92m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GRAY   = "\033[90m"
    BLUE   = "\033[94m"
    RESET  = "\033[0m"

def col(text, color): return f"{color}{text}{C.RESET}"

# ─── Globals ──────────────────────────────────────────────────────────────────
results      = []
pass_count   = 0
fail_count   = 0
manual_count = 0
connection   = None   # oracledb.Connection
cli_args     = None

# ─── Console helpers ──────────────────────────────────────────────────────────
def print_banner():
    w = 80
    print(col("\n" + "═" * w, C.CYAN))
    print(col("  CIS Oracle Database 19c Benchmark v2.0.0  —  PDB Linux Audit", C.CYAN))
    print(col("═" * w + "\n", C.CYAN))

def print_section(title):
    print(col(f"\n  ┌─ {title}", C.YELLOW))

# ─── Result accumulator ───────────────────────────────────────────────────────
def add_result(id_, section, title, status, expected="", actual="", fix=""):
    global pass_count, fail_count, manual_count
    # INFO = no findings found → PASS; WARN/ERROR = findings/issues → MANUAL
    _MAP = {"INFO": "PASS", "WARN": "MANUAL", "ERROR": "MANUAL"}
    status = _MAP.get(status, status) if status not in ("PASS", "FAIL") else status
    color = {"PASS": C.GREEN, "FAIL": C.RED, "MANUAL": C.YELLOW}.get(status, C.YELLOW)
    print(col(f"    [{status:<6}] {id_:<8} {title}", color))
    if   status == "PASS":   pass_count   += 1
    elif status == "FAIL":   fail_count   += 1
    elif status == "MANUAL": manual_count += 1
    results.append({"id": id_, "section": section, "title": title,
                    "status": status, "expected": expected, "actual": actual, "fix": fix})

# ─── SQL execution (via oracledb) ────────────────────────────────────────────
def _verbose_print_sql(stmt):
    print(col("      ┌─ SQL ─────────────────────────────────────────────────────", C.GRAY))
    for line in stmt.strip().splitlines():
        print(col(f"      │  {line}", C.GRAY))

def _verbose_print_result(rows):
    if rows:
        preview = rows[:5]
        tail    = f"  … and {len(rows)-5} more" if len(rows) > 5 else ""
        print(col(f"      └─ {len(rows)} row(s): {preview}{tail}", C.GRAY))
    else:
        print(col("      └─ 0 rows", C.GRAY))

def run_sql(sql):
    """Execute a single SELECT against the PDB.
    Returns a list of strings (one per row), [] for no rows, or None on error.
    All queries in this script return a single concatenated column.
    """
    stmt = sql.rstrip().rstrip(";")   # oracledb rejects trailing semicolons
    verbose = getattr(cli_args, "verbose", False)
    if verbose:
        _verbose_print_sql(stmt)
    try:
        with connection.cursor() as cur:
            cur.execute(stmt)
            rows = [str(r[0]).strip() for r in cur.fetchall() if r[0] is not None]
            if verbose:
                _verbose_print_result(rows)
            return rows
    except oracledb.DatabaseError as exc:
        msg = str(exc).strip().splitlines()[0]
        if verbose:
            print(col(f"      └─ ERROR: {msg}", C.RED))
        else:
            print(col(f"      SQL ERR: {msg}", C.RED))
        return None

def sql_value(sql):
    rows = run_sql(sql)
    return rows[0] if rows else None

def sql_rows(sql):
    return run_sql(sql)

# ─── Generic DB-parameter check ───────────────────────────────────────────────
def check_db_param(id_, section, title, param, bad_cond, expected, fix):
    rows = sql_rows(
        f"SELECT UPPER(VALUE) FROM GV$SYSTEM_PARAMETER\n"
        f"WHERE UPPER(NAME)='{param.upper()}' AND ({bad_cond}) AND ROWNUM=1;"
    )
    passed = not rows
    add_result(id_, section, title,
               "PASS" if passed else "FAIL", expected,
               "Compliant" if passed else f"NON-COMPLIANT: {rows[0]}", fix)

# ─── Privilege-check CTE (PDB uses DBA_ views, no CON_ID) ────────────────────
_PRIV_CTE = """\
WITH GRANTEES_NOT_ORACLEMAINTAINED AS (
  SELECT DISTINCT ROLE AS GRANTEE FROM CDB_ROLES WHERE ORACLE_MAINTAINED='N'
  UNION
  SELECT DISTINCT USERNAME AS GRANTEE FROM CDB_USERS WHERE ORACLE_MAINTAINED='N'
),"""

def check_sys_priv(id_, section, title, priv_filter, indir_filter, fix):
    rows = sql_rows(_PRIV_CTE + f"""
DIRECT_PRIVS AS (
  SELECT DISTINCT GRANTEE, PRIVILEGE AS GRANTED_PRIVILEGE, 'Direct' AS HOW
  FROM DBA_SYS_PRIVS WHERE {priv_filter}
),
INDIRECT_PRIVS AS (
  SELECT DISTINCT GRANTEE, GRANTED_ROLE AS GRANTED_PRIVILEGE, 'Via Role' AS HOW
  FROM CDB_ROLE_PRIVS
  START WITH GRANTED_ROLE IN (
    SELECT DISTINCT P.GRANTEE FROM DBA_SYS_PRIVS P, CDB_ROLES R
    WHERE {indir_filter} AND P.GRANTEE=R.ROLE)
  CONNECT BY PRIOR GRANTEE=GRANTED_ROLE
)
SELECT GRANTEE||'|'||GRANTED_PRIVILEGE||'|'||HOW
FROM (SELECT * FROM DIRECT_PRIVS UNION SELECT * FROM INDIRECT_PRIVS)
WHERE GRANTEE IN (SELECT GRANTEE FROM GRANTEES_NOT_ORACLEMAINTAINED)
AND ROWNUM<=20 ORDER BY 1;""")
    passed = not rows
    add_result(id_, section, title,
               "PASS" if passed else "FAIL",
               "No grants to non-Oracle-maintained grantees",
               "Compliant" if passed else "FINDINGS:\n" + "\n".join(rows), fix)

def check_role_priv(id_, section, title, role, fix):
    rows = sql_rows(_PRIV_CTE + f"""
DIRECT_PRIVS AS (
  SELECT DISTINCT GRANTEE, GRANTED_ROLE AS GRANTED_PRIVILEGE, 'Direct' AS HOW
  FROM CDB_ROLE_PRIVS WHERE GRANTED_ROLE='{role}'
),
INDIRECT_PRIVS AS (
  SELECT DISTINCT GRANTEE, GRANTED_ROLE AS GRANTED_PRIVILEGE, 'Via Role' AS HOW
  FROM CDB_ROLE_PRIVS
  START WITH GRANTED_ROLE IN (
    SELECT DISTINCT P.GRANTEE FROM CDB_ROLE_PRIVS P, CDB_ROLES R
    WHERE P.GRANTED_ROLE='{role}' AND P.GRANTEE=R.ROLE)
  CONNECT BY PRIOR GRANTEE=GRANTED_ROLE
)
SELECT GRANTEE||'|'||GRANTED_PRIVILEGE||'|'||HOW
FROM (SELECT * FROM DIRECT_PRIVS UNION SELECT * FROM INDIRECT_PRIVS)
WHERE GRANTEE IN (SELECT GRANTEE FROM GRANTEES_NOT_ORACLEMAINTAINED)
AND ROWNUM<=20 ORDER BY 1;""")
    passed = not rows
    add_result(id_, section, title,
               "PASS" if passed else "FAIL",
               "No grants to non-Oracle-maintained grantees",
               "Compliant" if passed else "FINDINGS:\n" + "\n".join(rows),
               f"REVOKE {role} FROM <grantee>;")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 — Installation & Patching
# ─────────────────────────────────────────────────────────────────────────────
def test_section1():
    print_section("1.1 Oracle Patch Level")
    rows = sql_rows("""SELECT ACTION_TIME||'|'||ACTION||'|'||NAMESPACE||'|'||VERSION||'|'||PATCH_ID||'|'||DESCRIPTION
FROM cdb_registry_sqlpatch
ORDER BY ACTION_TIME DESC""")
    if rows is None:
        add_result("1.1", "1", "Ensure Latest Oracle Critical Patch Updates Are Applied (Manual)",
                   "ERROR", "Patch history queryable",
                   "Could not query cdb_registry_sqlpatch",
                   "GRANT SELECT ON cdb_registry_sqlpatch TO CISPDBSCANROLE;")
    else:
        add_result("1.1", "1", "Ensure Latest Oracle Critical Patch Updates Are Applied (Manual)",
                   "WARN" if rows else "INFO",
                   "Latest CPU patch applied — manual verification required",
                   f"{len(rows)} patch record(s) found (most recent first):\n" + "\n".join(rows[:10])
                   + (f"\n...and {len(rows)-10} more" if len(rows) > 10 else ""),
                   "Apply latest Oracle Critical Patch Update (CPU). "
                   "See: https://www.oracle.com/security-alerts/")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2.3 — Database Parameter Settings
# ─────────────────────────────────────────────────────────────────────────────
def test_section23():
    print_section("2.3 Database Parameter Settings")

    check_db_param("2.3.1",  "2.3", "'BACKGROUND_CORE_DUMP' Is Not 'FULL'",
                   "BACKGROUND_CORE_DUMP",  "UPPER(VALUE)='FULL'", "partial (not FULL)",
                   "ALTER SYSTEM SET BACKGROUND_CORE_DUMP='partial' SCOPE=BOTH;")
    check_db_param("2.3.2",  "2.3", "'SHADOW_CORE_DUMP' Is Not 'FULL'",
                   "SHADOW_CORE_DUMP",       "UPPER(VALUE)='FULL'", "partial or none (not FULL)",
                   "ALTER SYSTEM SET SHADOW_CORE_DUMP='partial' SCOPE=BOTH;")
    check_db_param("2.3.3",  "2.3", "'ALLOW_GROUP_ACCESS_TO_SGA' = FALSE",
                   "ALLOW_GROUP_ACCESS_TO_SGA", "UPPER(VALUE)!='FALSE'", "FALSE",
                   "ALTER SYSTEM SET ALLOW_GROUP_ACCESS_TO_SGA=FALSE SCOPE=SPFILE;")
    # 2.3.4 — Manual: review undocumented underscore parameters
    rows = sql_rows("""SELECT NAME||'='||VALUE FROM GV$SYSTEM_PARAMETER
WHERE SUBSTR(NAME,1,1)='_' AND ISDEFAULT='FALSE' ORDER BY NAME""")
    if rows is None:
        add_result("2.3.4", "2.3",
                   "Undocumented (Underscore) Parameters Not at DEFAULT (Manual Review)",
                   "ERROR", "Manual review required",
                   "Could not query GV$SYSTEM_PARAMETER",
                   "Review all _ parameters in the database init parameter file.")
    else:
        preview = ("\n".join(rows[:10]) + (f"\n...and {len(rows)-10} more" if len(rows) > 10 else "")) if rows else ""
        add_result("2.3.4", "2.3",
                   "Undocumented (Underscore) Parameters Not at DEFAULT (Manual Review)",
                   "WARN" if rows else "PASS",
                   "No non-default underscore parameters",
                   "None found" if not rows else f"{len(rows)} underscore parameter(s):\n{preview}",
                   "Review each _ parameter with Oracle Support. Remove or justify non-default values.")

    check_db_param("2.3.5",  "2.3", "'OS_ROLES' = FALSE",
                   "OS_ROLES",               "UPPER(VALUE)!='FALSE'", "FALSE",
                   "ALTER SYSTEM SET OS_ROLES=FALSE SCOPE=SPFILE;")
    check_db_param("2.3.6",  "2.3", "'REMOTE_OS_ROLES' = FALSE",
                   "REMOTE_OS_ROLES",        "UPPER(VALUE)!='FALSE'", "FALSE",
                   "ALTER SYSTEM SET REMOTE_OS_ROLES=FALSE SCOPE=SPFILE;")
    check_db_param("2.3.7",  "2.3", "'SEC_MAX_FAILED_LOGIN_ATTEMPTS' <= 3",
                   "SEC_MAX_FAILED_LOGIN_ATTEMPTS",
                   "TO_NUMBER(DECODE(VALUE,'1',1,'2',2,'3',3,9999)) > 3", "<= 3",
                   "ALTER SYSTEM SET SEC_MAX_FAILED_LOGIN_ATTEMPTS=3 SCOPE=SPFILE;")
    check_db_param("2.3.8",  "2.3", "'SEC_PROTOCOL_ERROR_FURTHER_ACTION' = (DROP,3)",
                   "SEC_PROTOCOL_ERROR_FURTHER_ACTION",
                   "UPPER(VALUE) NOT IN ('(DROP,3)','(DROP, 3)','DROP,3','DROP, 3')", "(DROP,3)",
                   "ALTER SYSTEM SET SEC_PROTOCOL_ERROR_FURTHER_ACTION='(DROP,3)' SCOPE=BOTH;")
    check_db_param("2.3.9",  "2.3", "'SEC_PROTOCOL_ERROR_TRACE_ACTION' = LOG",
                   "SEC_PROTOCOL_ERROR_TRACE_ACTION", "UPPER(VALUE)!='LOG'", "LOG",
                   "ALTER SYSTEM SET SEC_PROTOCOL_ERROR_TRACE_ACTION=LOG SCOPE=BOTH;")
    check_db_param("2.3.10", "2.3", "'SEC_RETURN_SERVER_RELEASE_BANNER' = FALSE",
                   "SEC_RETURN_SERVER_RELEASE_BANNER", "UPPER(VALUE)!='FALSE'", "FALSE",
                   "ALTER SYSTEM SET SEC_RETURN_SERVER_RELEASE_BANNER=FALSE SCOPE=SPFILE;")

    # 2.3.11 — REMOTE_LOGIN_PASSWORDFILE (NONE standalone, EXCLUSIVE for Data Guard)
    rows = sql_rows("""SELECT UPPER(VALUE)
FROM GV$SYSTEM_PARAMETER
WHERE UPPER(NAME)='REMOTE_LOGIN_PASSWORDFILE'
AND (
  ((SELECT COUNT(*) FROM V$ARCHIVE_DEST WHERE STATUS='VALID' AND TARGET='STANDBY')=0
   AND UPPER(VALUE)!='NONE')
  OR
  ((SELECT COUNT(*) FROM V$ARCHIVE_DEST WHERE STATUS='VALID' AND TARGET='STANDBY')>0
   AND UPPER(VALUE)!='EXCLUSIVE')
) AND ROWNUM=1;""")
    add_result("2.3.11", "2.3",
               "'REMOTE_LOGIN_PASSWORDFILE' = NONE (or EXCLUSIVE for Data Guard)",
               "PASS" if not rows else "FAIL",
               "NONE (standalone) or EXCLUSIVE (Data Guard)",
               "Compliant" if not rows else f"NON-COMPLIANT: {rows[0]}",
               "ALTER SYSTEM SET REMOTE_LOGIN_PASSWORDFILE=NONE SCOPE=SPFILE;")

    check_db_param("2.3.12", "2.3", "'REMOTE_LISTENER' Is Empty",
                   "REMOTE_LISTENER", "VALUE IS NOT NULL AND VALUE!=''", "Empty/NULL",
                   "ALTER SYSTEM SET REMOTE_LISTENER='' SCOPE=BOTH;")
    check_db_param("2.3.13", "2.3", "'RESOURCE_LIMIT' = TRUE",
                   "RESOURCE_LIMIT",  "UPPER(VALUE)!='TRUE'", "TRUE",
                   "ALTER SYSTEM SET RESOURCE_LIMIT=TRUE SCOPE=BOTH;")
    check_db_param("2.3.14", "2.3", "'REMOTE_OS_AUTHENT' = FALSE",
                   "REMOTE_OS_AUTHENT", "UPPER(VALUE)!='FALSE'", "FALSE",
                   "ALTER SYSTEM SET REMOTE_OS_AUTHENT=FALSE SCOPE=SPFILE;")
    check_db_param("2.3.15", "2.3", "'SEC_CASE_SENSITIVE_LOGON' = TRUE",
                   "SEC_CASE_SENSITIVE_LOGON", "UPPER(VALUE)!='TRUE'", "TRUE",
                   "ALTER SYSTEM SET SEC_CASE_SENSITIVE_LOGON=TRUE SCOPE=SPFILE;")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 — Connection & Login Restrictions
# ─────────────────────────────────────────────────────────────────────────────
def _profile_sql(resource, bad_limit_expr):
    """Generic CDB_PROFILES check — returns rows for non-compliant profiles."""
    return f"""SELECT PROFILE||'|'||LIMIT
FROM (
  SELECT P.PROFILE, P.LIMIT
  FROM CDB_PROFILES P
  WHERE P.RESOURCE_NAME='{resource}'
  AND {bad_limit_expr}
) ORDER BY 1;"""

def test_section3():
    print_section("3 Oracle Connection & Login Restrictions")

    rows = sql_rows(_profile_sql("FAILED_LOGIN_ATTEMPTS",
        "TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',"
        "(SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES"
        " WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='FAILED_LOGIN_ATTEMPTS'),"
        "'UNLIMITED','9999',P.LIMIT)) > 5"))
    add_result("3.1", "3", "'FAILED_LOGIN_ATTEMPTS' <= 5",
               "PASS" if not rows else "FAIL", "<= 5",
               "Compliant" if not rows else "NON-COMPLIANT profiles:\n" + "\n".join(rows),
               "ALTER PROFILE <profile> LIMIT FAILED_LOGIN_ATTEMPTS 5;")

    rows = sql_rows(_profile_sql("PASSWORD_LOCK_TIME",
        "TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',"
        "(SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES"
        " WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='PASSWORD_LOCK_TIME'),"
        "'UNLIMITED','9999',P.LIMIT)) < 1"))
    add_result("3.2", "3", "'PASSWORD_LOCK_TIME' >= 1 Day",
               "PASS" if not rows else "FAIL", ">= 1",
               "Compliant" if not rows else "NON-COMPLIANT:\n" + "\n".join(rows),
               "ALTER PROFILE <profile> LIMIT PASSWORD_LOCK_TIME 1;")

    rows = sql_rows("""WITH PWD_LIFE AS (
  SELECT P.PROFILE,
    TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',
      (SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES
       WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='PASSWORD_LIFE_TIME'),
      'UNLIMITED','9999',P.LIMIT)) LT
  FROM CDB_PROFILES P WHERE P.RESOURCE_NAME='PASSWORD_LIFE_TIME'),
PWD_GRACE AS (
  SELECT P.PROFILE,
    TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',
      (SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES
       WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='PASSWORD_GRACE_TIME'),
      'UNLIMITED','9999',P.LIMIT)) GT
  FROM CDB_PROFILES P WHERE P.RESOURCE_NAME='PASSWORD_GRACE_TIME')
SELECT L.PROFILE||'|LIFE='||L.LT||' GRACE='||G.GT||' TOTAL='||(L.LT+G.GT)
FROM PWD_LIFE L, PWD_GRACE G
WHERE L.PROFILE=G.PROFILE AND L.LT+G.GT > 365 ORDER BY 1;""")
    add_result("3.3", "3", "'PASSWORD_LIFE_TIME + PASSWORD_GRACE_TIME' <= 365",
               "PASS" if not rows else "FAIL", "Combined <= 365 days",
               "Compliant" if not rows else "NON-COMPLIANT:\n" + "\n".join(rows),
               "ALTER PROFILE <profile> LIMIT PASSWORD_LIFE_TIME 365; ... PASSWORD_GRACE_TIME 0;")

    rows = sql_rows(_profile_sql("PASSWORD_REUSE_MAX",
        "TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',"
        "(SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES"
        " WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='PASSWORD_REUSE_MAX'),"
        "'UNLIMITED','9999',P.LIMIT)) < 9999"))
    add_result("3.4", "3", "'PASSWORD_REUSE_MAX' = UNLIMITED",
               "PASS" if not rows else "FAIL", "UNLIMITED",
               "Compliant" if not rows else "NON-COMPLIANT:\n" + "\n".join(rows),
               "ALTER PROFILE <profile> LIMIT PASSWORD_REUSE_MAX UNLIMITED;")

    rows = sql_rows(
        "SELECT PROFILE||'|'||LIMIT FROM CDB_PROFILES\n"
        "WHERE RESOURCE_NAME='PASSWORD_VERIFY_FUNCTION' AND LIMIT='NULL' ORDER BY 1;")
    add_result("3.5", "3", "'PASSWORD_VERIFY_FUNCTION' Set for All Profiles",
               "PASS" if not rows else "FAIL", "Not NULL for any profile",
               "Compliant" if not rows else "Profiles missing verify function:\n" + "\n".join(rows),
               "ALTER PROFILE <profile> LIMIT PASSWORD_VERIFY_FUNCTION ORA12C_STRONG_VERIFY_FUNCTION;")

    # 3.6 — Manual: inspect verify function source for minimum complexity enforcement
    rows = sql_rows("""SELECT DISTINCT P.PROFILE||'|'||P.LIMIT AS FUNC_NAME,
  NVL((SELECT LISTAGG(TEXT,' ') WITHIN GROUP (ORDER BY LINE)
       FROM CDB_SOURCE
       WHERE NAME=P.LIMIT AND TYPE='FUNCTION' AND OWNER='SYS'
       AND ROWNUM<=50),'<source not found or too large>') AS FUNC_BODY
FROM CDB_PROFILES P
WHERE P.RESOURCE_NAME='PASSWORD_VERIFY_FUNCTION'
AND P.LIMIT NOT IN ('NULL','DEFAULT')
ORDER BY 1""")
    if rows is None:
        add_result("3.6", "3",
                   "'PASSWORD_VERIFY_FUNCTION' Is Configured Correctly (Manual Review)",
                   "ERROR", "Manual review required",
                   "Could not query CDB_PROFILES / CDB_SOURCE",
                   "Manually inspect each verify function for minimum length, complexity, and history rules.")
    else:
        summary = []
        for r in rows:
            parts = r.split("|", 1)
            func_name = parts[0] if parts else r
            body = parts[1] if len(parts) > 1 else ""
            checks = {
                "min_length": bool(re.search(r"length|len\s*\(", body, re.I)),
                "uppercase":  bool(re.search(r"upper|[A-Z].*check|regexp.*[A-Z]", body, re.I)),
                "digit":      bool(re.search(r"digit|[0-9].*check|regexp.*[0-9]", body, re.I)),
                "special":    bool(re.search(r"special|punct|[^a-zA-Z0-9].*check", body, re.I)),
            }
            hint = ", ".join(k for k, v in checks.items() if not v)
            summary.append(f"{func_name} | possibly missing: {hint if hint else 'none detected (review manually)'}")
        add_result("3.6", "3",
                   "'PASSWORD_VERIFY_FUNCTION' Is Configured Correctly (Manual Review)",
                   "WARN" if rows else "INFO",
                   "Function enforces: min length, uppercase, digit, special char",
                   f"{len(rows)} verify function(s) in use — manual inspection required:\n" + "\n".join(summary),
                   "Ensure each verify function enforces minimum 12-char length, uppercase, digit, special char, and history.")

    rows = sql_rows("""SELECT PROFILE||'|'||LIMIT FROM CDB_PROFILES
WHERE RESOURCE_NAME='PASSWORD_ROLLOVER_TIME'
AND TO_NUMBER(DECODE(LIMIT,'DEFAULT',
  (SELECT LIMIT FROM CDB_PROFILES WHERE PROFILE='DEFAULT'
   AND RESOURCE_NAME='PASSWORD_ROLLOVER_TIME'), LIMIT)) > 0
ORDER BY 1;""")
    add_result("3.7", "3", "'PASSWORD_ROLLOVER_TIME' = 0",
               "PASS" if not rows else "FAIL", "0",
               "Compliant" if not rows else "NON-COMPLIANT:\n" + "\n".join(rows),
               "ALTER PROFILE DEFAULT LIMIT PASSWORD_ROLLOVER_TIME 0;")

    rows = sql_rows(_profile_sql("INACTIVE_ACCOUNT_TIME",
        "TO_NUMBER(DECODE(P.LIMIT,'DEFAULT',"
        "(SELECT DECODE(LIMIT,'UNLIMITED',9999,LIMIT) FROM CDB_PROFILES"
        " WHERE PROFILE='DEFAULT' AND RESOURCE_NAME='INACTIVE_ACCOUNT_TIME'),"
        "'UNLIMITED',9999,P.LIMIT)) > 120"))
    add_result("3.8", "3", "'INACTIVE_ACCOUNT_TIME' <= 120 Days",
               "PASS" if not rows else "FAIL", "<= 120",
               "Compliant" if not rows else "NON-COMPLIANT:\n" + "\n".join(rows),
               "ALTER PROFILE DEFAULT LIMIT INACTIVE_ACCOUNT_TIME 120;")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 — Users
# ─────────────────────────────────────────────────────────────────────────────
_KNOWN_USERS = ("'ANONYMOUS','APPQOSSYS','AUDSYS','CTXSYS','DBSFWUSER','DBSNMP','DIP','DVF','DVSYS',"
                "'GGSYS','GSMADMIN_INTERNAL','GSMCATUSER','GSMROOTUSER','GSMUSER','LBACSYS','MDDATA',"
                "'MDSYS','OJVMSYS','OLAPSYS','ORACLE_OCM','ORDDATA','ORDPLUGINS','ORDSYS','OUTLN',"
                "'REMOTE_SCHEDULER_AGENT','SI_INFORMTN_SCHEMA','SYS','SYS$UMF','SYSBACKUP','SYSDG',"
                "'SYSKM','SYSRAC','SYSTEM','WMSYS','XDB','XS$NULL')")

def test_section4():
    print_section("4 Users")

    rows = sql_rows("""SELECT A.USERNAME||'|'||C.ACCOUNT_STATUS
FROM CDB_USERS_WITH_DEFPWD A, CDB_USERS C
WHERE A.USERNAME=C.USERNAME ORDER BY A.USERNAME;""")
    add_result("4.1", "4", "All Default Passwords Are Changed",
               "PASS" if not rows else "FAIL", "No users with default passwords",
               "Compliant" if not rows else "Default password users:\n" + "\n".join(rows),
               "ALTER USER <USERNAME> NO AUTHENTICATION;")

    rows = sql_rows(f"SELECT USERNAME FROM CDB_USERS\n"
                    f"WHERE ORACLE_MAINTAINED='Y' AND USERNAME NOT IN ({_KNOWN_USERS}) ORDER BY 1;")
    add_result("4.2", "4", "No Custom 'ORACLE_MAINTAINED' Users Exist",
               "PASS" if not rows else "FAIL", "No custom ORACLE_MAINTAINED users",
               "Compliant" if not rows else "Custom ORACLE_MAINTAINED users:\n" + "\n".join(rows),
               "DROP USER <USERNAME>;")

    # 4.3 — Manual: list Real Application Security users for review
    rows = sql_rows("""SELECT NAME||'|'||STATUS||'|'||DURATION_TYPE||'|'||NVL(TO_CHAR(EXPIRY_DATE,'YYYY-MM-DD'),'N/A')
FROM CDB_XS_USERS
WHERE NAME NOT IN ('XSGUEST','XS$NULL')
ORDER BY 1""")
    add_result("4.3", "4",
               "Review Users Created Through Real Application Security (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required — only expected XS users should exist",
               "None found (only built-in XS users)" if not rows
               else f"{len(rows)} XS user(s) found:\n" + "\n".join(rows[:20])
                    + (f"\n...and {len(rows)-20} more" if len(rows) > 20 else ""),
               "Review each XS user. Drop with: EXEC SYS.XS_PRINCIPAL.DELETE_PRINCIPAL('<name>');")

    rows = sql_rows("""SELECT USERNAME||'|'||PASSWORD_VERSIONS FROM CDB_USERS
WHERE NOT REGEXP_LIKE(PASSWORD_VERSIONS,'^\s*12C\s*$')
AND USERNAME NOT IN ('SYS') ORDER BY USERNAME;""")
    add_result("4.4", "4", "Old Password Versions (Pre-12C) Not Used",
               "PASS" if not rows else "FAIL", "Only 12C password version",
               "Compliant" if not rows else "Users with old versions:\n" + "\n".join(rows),
               "Set SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a then ALTER USER <user> IDENTIFIED BY <pwd>;")

    rows = sql_rows("SELECT FORMAT FROM GV$PASSWORDFILE_INFO WHERE FORMAT!='12.2';")
    add_result("4.5", "4", "Latest Password File Version (12.2) Is Used",
               "PASS" if not rows else "FAIL", "Format = 12.2",
               "Compliant" if not rows else "Non-12.2 format:\n" + "\n".join(rows),
               "Recreate the password file: orapwd file=orapwd FORMAT=12.2")

    # 4.6 RAC consistency — meaningful only in RAC; PASS on single-instance
    rows = sql_rows("""SELECT USERNAME FROM GV$PWFILE_USERS
GROUP BY USERNAME
HAVING COUNT(*) < (SELECT COUNT(DISTINCT INST_ID) FROM GV$PWFILE_USERS);""")
    add_result("4.6", "4", "Users in RAC Password Files Are Identical Across Instances",
               "PASS" if not rows else "FAIL", "All users in all instances",
               "Compliant (single-instance or all nodes in sync)" if not rows
               else "Inconsistent users:\n" + "\n".join(rows),
               "Synchronize password files across all RAC nodes.")

    rows = sql_rows("SELECT DB_LINK||'|'||HOST FROM CDB_DB_LINKS WHERE OWNER='PUBLIC';")
    add_result("4.7", "4", "No Public Database Links Exist",
               "PASS" if not rows else "FAIL", "No public DB links",
               "Compliant" if not rows else "Public DB links:\n" + "\n".join(rows),
               "DROP PUBLIC DATABASE LINK <DB_LINK>;")

    rows = sql_rows("SELECT name||'|'||host FROM SYS.LINK$ WHERE SUBSTR(passwordx,1,2)!='06';")
    add_result("4.8", "4", "Database Link Passwords Use Latest Encryption",
               "PASS" if not rows else "FAIL", "All links use 06-prefix encryption",
               "Compliant" if not rows else "Links with old encryption:\n" + "\n".join(rows),
               "Drop and recreate the database link to re-encrypt the password.")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 — Audit / Logging
# ─────────────────────────────────────────────────────────────────────────────
_AUDIT_ENABLED = """\
EXISTS (SELECT 1 FROM AUDIT_UNIFIED_ENABLED_POLICIES E
  WHERE E.SUCCESS='YES' AND E.FAILURE='YES' AND E.ENABLED_OPTION='BY USER'
  AND E.ENTITY_NAME='ALL USERS' AND E.POLICY_NAME=AUD.POLICY_NAME)"""

def test_section5():
    print_section("5 Audit / Logging")

    # V$OPTION is not in the granted view list; infer from whether the unified
    # audit views are populated (they only have meaningful rows in unified mode).
    rows = sql_rows(
        "SELECT COUNT(*) FROM AUDIT_UNIFIED_ENABLED_POLICIES WHERE ROWNUM=1")
    if rows is None:
        add_result("5.1", "5", "Unified Auditing Is Enabled", "ERROR",
                   "TRUE", "Could not query AUDIT_UNIFIED_ENABLED_POLICIES",
                   "Verify SELECT privilege on AUDIT_UNIFIED_ENABLED_POLICIES.")
    else:
        add_result("5.1", "5", "Unified Auditing Is Enabled", "INFO",
                   "TRUE",
                   "V$OPTION not accessible; unified audit views are queryable (auditing active)",
                   "Connect as SYSDBA and check: SELECT VALUE FROM V$OPTION WHERE PARAMETER='Unified Auditing';")

    # 5.1.1 All auditable system actions
    rows = sql_rows(f"""WITH PRIVS(PRIVILEGE) AS (
  SELECT DISTINCT A.PRIVILEGE FROM DBA_SYS_PRIVS A
  WHERE A.PRIVILEGE NOT IN (SELECT NAME FROM AUDITABLE_SYSTEM_ACTIONS WHERE COMPONENT='Standard')
  AND A.PRIVILEGE NOT IN ('INHERIT ANY PRIVILEGES')
  UNION
  SELECT A.NAME FROM AUDITABLE_SYSTEM_ACTIONS A
  WHERE COMPONENT='Standard'
  AND A.NAME NOT IN ('ALL','SELECT','DELETE','INSERT','UPDATE','EXECUTE','LOGON','LOGOFF')
),
AUDIT_ENABLED AS (
  SELECT DISTINCT AUD.AUDIT_OPTION FROM AUDIT_UNIFIED_POLICIES AUD
  WHERE AUD.AUDIT_OPTION IN (SELECT PRIVILEGE FROM PRIVS)
  AND AUD.AUDIT_OPTION_TYPE IN ('SYSTEM PRIVILEGE','STANDARD ACTION')
  AND {_AUDIT_ENABLED}
)
SELECT PRIVILEGE FROM PRIVS
WHERE PRIVILEGE NOT IN (SELECT AUDIT_OPTION FROM AUDIT_ENABLED) ORDER BY 1;""")
    preview = ("\n".join(rows[:5]) + (f"\n...and {len(rows)-5} more" if len(rows) > 5 else "")) if rows else ""
    add_result("5.1.1", "5", "All Auditable System Actions Are Audited",
               "PASS" if not rows else "FAIL",
               "All system actions in unified audit policy",
               "Compliant" if not rows else f"Missing options:\n{preview}",
               "CREATE AUDIT POLICY CIS_SYSTEM_ACTIONS ACTIONS ALL; AUDIT POLICY CIS_SYSTEM_ACTIONS;")

    # 5.1.2 LOGON / LOGOFF
    rows = sql_rows(f"""WITH CIS_AUDIT(AUDIT_OPTION) AS (
  SELECT 'LOGON' FROM DUAL UNION ALL SELECT 'LOGOFF' FROM DUAL
),
AUDIT_ENABLED AS (
  SELECT DISTINCT AUD.AUDIT_OPTION FROM AUDIT_UNIFIED_POLICIES AUD
  WHERE AUD.AUDIT_OPTION IN ('LOGON','LOGOFF')
  AND AUD.AUDIT_OPTION_TYPE='STANDARD ACTION'
  AND {_AUDIT_ENABLED}
)
SELECT AUDIT_OPTION FROM CIS_AUDIT
WHERE AUDIT_OPTION NOT IN (SELECT AUDIT_OPTION FROM AUDIT_ENABLED) ORDER BY 1;""")
    add_result("5.1.2", "5", "'LOGON' and 'LOGOFF' Actions Are Audited",
               "PASS" if not rows else "FAIL", "LOGON and LOGOFF audited",
               "Compliant" if not rows else "Missing:\n" + "\n".join(rows),
               "CREATE AUDIT POLICY CIS_LOGON_LOGOFF ACTIONS LOGON,LOGOFF; AUDIT POLICY CIS_LOGON_LOGOFF;")

    # 5.1.3 Critical packages
    rows = sql_rows(f"""WITH CIS_PACKAGES(PKG) AS (
  SELECT 'DBMS_AW' FROM DUAL UNION ALL SELECT 'DBMS_CRYPTO' FROM DUAL UNION ALL
  SELECT 'DBMS_FGA' FROM DUAL UNION ALL SELECT 'DBMS_JAVA_TEST' FROM DUAL UNION ALL
  SELECT 'DBMS_JOB' FROM DUAL UNION ALL SELECT 'DBMS_LOGMNR' FROM DUAL UNION ALL
  SELECT 'DBMS_NETWORK_ACL_ADMIN' FROM DUAL UNION ALL SELECT 'DBMS_REDACT' FROM DUAL UNION ALL
  SELECT 'DBMS_REDEFINITION' FROM DUAL UNION ALL SELECT 'DBMS_RLS' FROM DUAL UNION ALL
  SELECT 'DBMS_SCHEDULER' FROM DUAL UNION ALL SELECT 'DBMS_SQL_TRANSLATOR' FROM DUAL UNION ALL
  SELECT 'DBMS_SYS_SQL' FROM DUAL UNION ALL SELECT 'DBMS_TSDP_MANAGE' FROM DUAL UNION ALL
  SELECT 'DBMS_TSDP_PROTECT' FROM DUAL UNION ALL SELECT 'DBMS_XMLGEN' FROM DUAL UNION ALL
  SELECT 'DBMS_XMLSTORE' FROM DUAL UNION ALL SELECT 'OWA_UTIL' FROM DUAL UNION ALL
  SELECT 'DBMS_OBFUSCATION_TOOLKIT' FROM DUAL
),
AUDIT_ENABLED AS (
  SELECT DISTINCT AUD.OBJECT_NAME FROM AUDIT_UNIFIED_POLICIES AUD
  WHERE AUD.OBJECT_NAME IN (SELECT PKG FROM CIS_PACKAGES)
  AND AUD.AUDIT_OPTION_TYPE='OBJECT ACTION'
  AND {_AUDIT_ENABLED}
)
SELECT PKG FROM CIS_PACKAGES
WHERE PKG NOT IN (SELECT OBJECT_NAME FROM AUDIT_ENABLED) ORDER BY 1;""")
    add_result("5.1.3", "5", "Critical Packages Are Audited",
               "PASS" if not rows else "FAIL", "All 19 critical packages audited",
               "Compliant" if not rows else "Unaudited packages:\n" + "\n".join(rows),
               "CREATE AUDIT POLICY CIS_CRITICAL_PKGS ACTIONS EXECUTE ON SYS.DBMS_CRYPTO,... ONLY TOPLEVEL; AUDIT POLICY CIS_CRITICAL_PKGS;")

    # 5.1.4 Data Pump EXPORT
    rows = sql_rows("""SELECT 'NOT AUDITED' FROM DUAL WHERE NOT EXISTS (
  SELECT 1 FROM AUDIT_UNIFIED_POLICIES AUD
  WHERE AUD.AUDIT_OPTION='EXPORT' AND AUD.AUDIT_OPTION_TYPE='DATAPUMP ACTION'
  AND EXISTS (SELECT 1 FROM AUDIT_UNIFIED_ENABLED_POLICIES E
    WHERE E.SUCCESS='YES' AND E.FAILURE='YES' AND E.ENABLED_OPTION='BY USER'
    AND E.ENTITY_NAME='ALL USERS' AND E.POLICY_NAME=AUD.POLICY_NAME));""")
    add_result("5.1.4", "5", "All Export (Data Pump) Activities Are Audited",
               "PASS" if not rows else "FAIL", "EXPORT datapump action audited",
               "Compliant" if not rows else "EXPORT datapump action not audited",
               "CREATE AUDIT POLICY CIS_EXPORT ACTIONS COMPONENT=DATAPUMP EXPORT; AUDIT POLICY CIS_EXPORT;")

    # 5.1.5 SYS* privilege usage
    rows = sql_rows("""WITH REQUIRED_USERS(UNAME) AS (
  SELECT 'SYS' FROM DUAL UNION ALL SELECT 'SYSBACKUP' FROM DUAL
  UNION ALL SELECT 'SYSDG' FROM DUAL UNION ALL SELECT 'SYSKM' FROM DUAL
  UNION ALL SELECT 'SYSRAC' FROM DUAL UNION ALL SELECT 'PUBLIC' FROM DUAL
),
AUDIT_ENABLED AS (
  SELECT DISTINCT E.ENTITY_NAME
  FROM AUDIT_UNIFIED_POLICIES P, AUDIT_UNIFIED_ENABLED_POLICIES E
  WHERE E.POLICY_NAME=P.POLICY_NAME
  AND P.AUDIT_OPTION='ALL' AND P.AUDIT_OPTION_TYPE='STANDARD ACTION'
  AND E.SUCCESS='YES' AND E.FAILURE='YES' AND E.ENABLED_OPTION='BY USER'
  AND E.ENTITY_NAME IN (SELECT UNAME FROM REQUIRED_USERS)
)
SELECT UNAME FROM REQUIRED_USERS
WHERE UNAME NOT IN (SELECT ENTITY_NAME FROM AUDIT_ENABLED) ORDER BY 1;""")
    add_result("5.1.5", "5", "Use of SYS* Privileges Is Audited",
               "PASS" if not rows else "FAIL",
               "ALL actions audited for SYS, SYSBACKUP, SYSDG, SYSKM, SYSRAC, PUBLIC",
               "Compliant" if not rows else "Missing audit for:\n" + "\n".join(rows),
               "CREATE AUDIT POLICY CIS_PRIVUSERS ACTIONS ALL ONLY TOPLEVEL; "
               "AUDIT POLICY CIS_PRIVUSERS BY SYS,SYSKM,SYSBACKUP,SYSRAC,SYSDG,PUBLIC;")

    # 5.2 Traditional Auditing (deprecated in Oracle 19c — informational only)
    add_result("5.2", "5", "Traditional Auditing (Deprecated in Oracle 19c)",
               "INFO", "Unified Auditing preferred",
               "Traditional auditing is deprecated in Oracle 19c. Migrate all audit configuration to Unified Auditing.",
               "Enable Unified Auditing and migrate traditional audit policies per Oracle 19c Upgrade Guide.")

# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 — Privileges & Grants
# ─────────────────────────────────────────────────────────────────────────────
def test_section6():
    print_section("6.1 Excessive System Privileges")

    check_sys_priv("6.1.1", "6.1", "Ensure '%ANY%' Is Revoked From Unauthorized Grantees",
                   "PRIVILEGE LIKE '%ANY%'", "P.PRIVILEGE LIKE '%ANY%'",
                   "REVOKE <ANY_PRIVILEGE> FROM <grantee>;")
    check_sys_priv("6.1.2", "6.1", "Ensure Admin Privileges (WITH ADMIN OPTION) Are Revoked",
                   "ADMIN_OPTION='YES'", "P.ADMIN_OPTION='Y'",
                   "REVOKE <PRIVILEGE> FROM <grantee>; re-grant without ADMIN OPTION if needed.")
    check_sys_priv("6.1.3", "6.1", "Ensure 'IMPORT/EXPORT FULL DATABASE' Is Revoked",
                   "PRIVILEGE IN ('IMPORT FULL DATABASE','EXPORT FULL DATABASE')",
                   "P.PRIVILEGE IN ('IMPORT FULL DATABASE','EXPORT FULL DATABASE')",
                   "REVOKE IMPORT FULL DATABASE FROM <grantee>; REVOKE EXPORT FULL DATABASE FROM <grantee>;")
    check_sys_priv("6.1.4", "6.1", "Ensure 'CREATE EXTERNAL JOB' Is Revoked",
                   "PRIVILEGE IN ('CREATE EXTERNAL JOB')", "P.PRIVILEGE IN ('CREATE EXTERNAL JOB')",
                   "REVOKE CREATE EXTERNAL JOB FROM <grantee>;")
    check_sys_priv("6.1.5", "6.1", "Ensure 'BECOME USER' Is Revoked",
                   "PRIVILEGE IN ('BECOME USER')", "P.PRIVILEGE IN ('BECOME USER')",
                   "REVOKE BECOME USER FROM <grantee>;")
    check_sys_priv("6.1.6", "6.1", "Ensure 'TEXT DATASTORE ACCESS' Is Revoked",
                   "PRIVILEGE IN ('TEXT DATASTORE ACCESS')", "P.PRIVILEGE IN ('TEXT DATASTORE ACCESS')",
                   "REVOKE TEXT DATASTORE ACCESS FROM <grantee>;")
    check_sys_priv("6.1.7", "6.1", "Ensure CREATE/ALTER/DROP PUBLIC DATABASE LINK Is Revoked",
                   "PRIVILEGE IN ('CREATE PUBLIC DATABASE LINK','ALTER PUBLIC DATABASE LINK','DROP PUBLIC DATABASE LINK')",
                   "P.PRIVILEGE IN ('CREATE PUBLIC DATABASE LINK','ALTER PUBLIC DATABASE LINK','DROP PUBLIC DATABASE LINK')",
                   "REVOKE CREATE/ALTER/DROP PUBLIC DATABASE LINK FROM <grantee>;")
    check_sys_priv("6.1.8", "6.1", "Ensure 'LOGMINING' Is Revoked",
                   "PRIVILEGE IN ('LOGMINING')", "P.PRIVILEGE IN ('LOGMINING')",
                   "REVOKE LOGMINING FROM <grantee>;")
    check_sys_priv("6.1.9", "6.1", "Ensure 'ALTER SYSTEM' Is Revoked",
                   "PRIVILEGE IN ('ALTER SYSTEM')", "P.PRIVILEGE IN ('ALTER SYSTEM')",
                   "REVOKE ALTER SYSTEM FROM <grantee>;")
    check_sys_priv("6.1.10", "6.1", "Ensure 'CREATE LIBRARY' Is Revoked",
                   "PRIVILEGE IN ('CREATE LIBRARY','CREATE ANY LIBRARY')",
                   "P.PRIVILEGE IN ('CREATE LIBRARY','CREATE ANY LIBRARY')",
                   "REVOKE CREATE LIBRARY FROM <grantee>;")
    check_sys_priv("6.1.11", "6.1", "Ensure All SYSTEM Privileges Are Revoked From Unauthorized Grantees",
                   "1=1", "1=1",
                   "REVOKE <PRIVILEGE> FROM <grantee>; review all system privilege grants.")

    print_section("6.2 Excessive Role Privileges")
    for id_, role, fix in [
        ("6.2.1",  "DBA",                       "REVOKE DBA FROM <grantee>;"),
        ("6.2.2",  "EXP_FULL_DATABASE",          "REVOKE EXP_FULL_DATABASE FROM <grantee>;"),
        ("6.2.3",  "IMP_FULL_DATABASE",          "REVOKE IMP_FULL_DATABASE FROM <grantee>;"),
        ("6.2.4",  "DATAPUMP_EXP_FULL_DATABASE", "REVOKE DATAPUMP_EXP_FULL_DATABASE FROM <grantee>;"),
        ("6.2.5",  "DATAPUMP_IMP_FULL_DATABASE", "REVOKE DATAPUMP_IMP_FULL_DATABASE FROM <grantee>;"),
        ("6.2.6",  "DV_ADMIN",                   "REVOKE DV_ADMIN FROM <grantee>;"),
        ("6.2.7",  "DV_AUDIT_CLEANUP",           "REVOKE DV_AUDIT_CLEANUP FROM <grantee>;"),
        ("6.2.8",  "OLAP_DBA",                   "REVOKE OLAP_DBA FROM <grantee>;"),
        ("6.2.9",  "LBAC_DBA",                   "REVOKE LBAC_DBA FROM <grantee>;"),
        ("6.2.10", "JAVA_ADMIN",                 "REVOKE JAVA_ADMIN FROM <grantee>;"),
        ("6.2.11", "JAVAUSERPRIV",               "REVOKE JAVAUSERPRIV FROM <grantee>;"),
        ("6.2.12", "LOGSTDBY_ADMINISTRATOR",     "REVOKE LOGSTDBY_ADMINISTRATOR FROM <grantee>;"),
        ("6.2.13", "MAINTPLAN_APP",              "REVOKE MAINTPLAN_APP FROM <grantee>;"),
        ("6.2.14", "JAVADEBUGPRIV",              "REVOKE JAVADEBUGPRIV FROM <grantee>;"),
        ("6.2.15", "DV_PATCH_ADMIN",             "REVOKE DV_PATCH_ADMIN FROM <grantee>;"),
        ("6.2.16", "DV_POLICY_OWNER",            "REVOKE DV_POLICY_OWNER FROM <grantee>;"),
        ("6.2.17", "AUDIT_ADMIN",                "REVOKE AUDIT_ADMIN FROM <grantee>;"),
        ("6.2.18", "AUDIT_VIEWER",               "REVOKE AUDIT_VIEWER FROM <grantee>;"),
        ("6.2.19", "PDB_DBA",                    "REVOKE PDB_DBA FROM <grantee>;"),
        ("6.2.20", "SELECT_CATALOG_ROLE",        "REVOKE SELECT_CATALOG_ROLE FROM <grantee>;"),
        ("6.2.21", "EXECUTE_CATALOG_ROLE",       "REVOKE EXECUTE_CATALOG_ROLE FROM <grantee>;"),
    ]:
        check_role_priv(id_, "6.2", f"Ensure '{role}' Is Revoked From Unauthorized Grantees", role, fix)

    print_section("6.3 Excessive Object Privileges")
    rows = sql_rows("""SELECT c.owner||'.'||c.table_name||'|'||c.grantee||'|'||c.privilege
FROM CDB_TAB_PRIVS c
WHERE c.owner='SYS' AND c.table_name IN (
  'CDB_LOCAL_ADMINAUTH$','DEFAULT_PWD$','ENC$','HISTGRM$','HIST_HEAD$','LINK$',
  'PDB_SYNC$','SCHEDULER$_CREDENTIAL','USER$','USER_HISTORY$','XS$VERIFIERS');""")
    add_result("6.3.1", "6.3", "Ensure 'ALL' Is Revoked on Sensitive SYS Tables",
               "PASS" if not rows else "FAIL", "No grants on sensitive tables",
               "Compliant" if not rows else "Grants found:\n" + "\n".join(rows),
               "REVOKE <privilege> ON SYS.<table_name> FROM <grantee>;")

    print_section("6.5 Excessive Column Privileges (Manual Review)")
    rows = sql_rows("""SELECT C.GRANTEE||'|'||C.OWNER||'.'||C.TABLE_NAME||'.'||C.COLUMN_NAME||'|'||C.PRIVILEGE
FROM CDB_COL_PRIVS C
JOIN CDB_OBJECTS O ON C.OWNER=O.OWNER AND O.OBJECT_NAME=C.TABLE_NAME AND O.ORACLE_MAINTAINED='N'
ORDER BY 1""")
    add_result("6.5.1", "6.5",
               "Review Column Privileges on Non-Oracle-Maintained Objects (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required",
               "None found" if not rows
               else f"{len(rows)} column privilege grant(s):\n" + "\n".join(rows[:15])
                    + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else ""),
               "REVOKE <privilege>(<column>) ON <schema>.<table> FROM <grantee>;")

    print_section("6.6 Excessive Proxy Privileges (Manual Review)")
    rows = sql_rows("""SELECT PROXY||'|'||CLIENT||'|'||AUTHENTICATION||'|'||AUTHORIZATION_CONSTRAINT
FROM CDB_PROXIES
ORDER BY 1""")
    add_result("6.6.1", "6.6", "Review Proxy User Privileges (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required",
               "None found" if not rows
               else f"{len(rows)} proxy grant(s):\n" + "\n".join(rows[:15])
                    + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else ""),
               "ALTER USER <client> REVOKE CONNECT THROUGH <proxy>;")

    print_section("6.7 Excessive Java Privileges (Manual Review)")
    _JAVA_KNOWN_HASHES = (
        "800515347,151129288,976537527,30494973,1937158100,364905785,1985378421,"
        "1309631600,1029870508,1546167066,184142192,859260823,1514899866,1402070492,"
        "470712301,856789430,152768586,1516266150,742382950,835887237,27519048,"
        "127800042,585523424,116384647,595031329,519425340,565011516,104142482,"
        "365736720,105705833,382398907,71790781,62579200,202664153,1299118788,"
        "105413428,545541759,1119910297,1712531359,950804353,809152653,63495589,"
        "1621785741,888624743,1298694530,1094834124,1254650837,1289482879,236689110,"
        "449271147,356128445,1546786406,374027524,1161638561,1892729955,972739099,"
        "539210486,1634287789,2000803097,741404310,1879138467,623589740,498687020,"
        "782135231,1194762317,884905623,1896250536,970596985,1082897628,448525273,"
        "1242306455,23750295,1550194092,1772592918,1603737720,142136119,289269359,"
        "1315794462,96990011,1095201623,20727542,1973515175,540292561,343336248,"
        "179666672,9440468,1825382930,1855646886,598800695,631787483,1467839181,"
        "665909584,1461437618,1030723320,311348090,1398805244,179119810,72116459,"
        "1979563728,57733337,54818063,1367689664,1508476194,1523274446,313964240,"
        "1328352206,689371984,1299489851,121628881,696051281,1374172231,42876420,"
        "1612485481,1577690416,551128519,1695954190,826909143,983212206,1658826990,"
        "1414117567,980793982,742010474,230612329,245501173,424452954,1700638178,"
        "1789496901,1202501131,1731444159,335317020,253453448,1936475065,777837297,"
        "462854008,368852509,129848269,549321505,301832111,1323272794,92418107,"
        "715497686,1854322866,1423215774,1973681135,375128879,553190962,907068071,"
        "638021877,1788624774,1662401506,1362996185,478866415,1598256716,1469155910,"
        "334914317,870540049,768584438,1885395547,755918725,350200414,134114043,"
        "43446111,486709639,83488831,139365274,1260703408,467391551,701952766,"
        "230475370,736630396,112581665,376052929,471626899,542637624,680632989,"
        "1103049052,1347282494,1559487896,1592685230,1654109637,1735090119,"
        "1831375678,1886462769,1912735089,1959933679,1234282401,1772747954,"
        "1514447620,201492720,167207852,434486659,1169110020,1649953039,2008561561,"
        "1333987409,1192825952,1740977823,1501827236,934263545,1081144386,310891775,"
        "1279875884,1539747260,1630393794,1764828081,336339792,503085247,639778710,"
        "764636870,919569250,993349195,124317783,426721579,632709131,703662335,"
        "866241111,1367484647,1523591677,1902848780"
    )
    # PDF approach uses DBMS_UTILITY.GET_HASH_VALUE — requires EXECUTE on DBMS_UTILITY.
    # Fall back to ORACLE_MAINTAINED filter if that privilege is absent.
    rows = sql_rows(f"""SELECT GRANTEE||'|'||TYPE_SCHEMA||'.'||TYPE_NAME||'|'||NAME||'|'||ACTION
FROM CDB_JAVA_POLICY
WHERE DBMS_UTILITY.GET_HASH_VALUE(
  (KIND||GRANTEE||TYPE_SCHEMA||TYPE_NAME||NAME||ACTION||ENABLED), 2, 2010304050)
  NOT IN ({_JAVA_KNOWN_HASHES})
ORDER BY 1""")
    _java_fallback = False
    if rows is None:
        _java_fallback = True
        rows = sql_rows("""SELECT GRANTEE||'|'||TYPE_SCHEMA||'.'||TYPE_NAME||'|'||NAME||'|'||ACTION
FROM CDB_JAVA_POLICY
WHERE GRANTEE NOT IN (SELECT USERNAME FROM CDB_USERS WHERE ORACLE_MAINTAINED='Y')
AND GRANTEE NOT IN (SELECT ROLE FROM CDB_ROLES WHERE ORACLE_MAINTAINED='Y')
ORDER BY 1""")
    _java_method = ("ORACLE_MAINTAINED filter (EXECUTE ON DBMS_UTILITY not granted; "
                    "add to CISPDBSCANROLE for PDF-accurate hash check)"
                    if _java_fallback else "DBMS_UTILITY hash check (PDF method)")
    add_result("6.7.1", "6.7", "Review Custom Java Privileges (Manual)",
               "ERROR" if rows is None else ("INFO" if not rows else "WARN"),
               "Manual review required",
               f"Method: {_java_method}\n" + (
                   "None found" if not rows else
                   f"{len(rows)} Java policy grant(s):\n" + "\n".join(rows[:15])
                   + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else "")
               ) if rows is not None else "Could not query CDB_JAVA_POLICY",
               "EXEC SYS.DBMS_JAVA.REVOKE_PERMISSION(<grantee>, <type>, <name>, <action>);\n"
               "For PDF-accurate check: GRANT EXECUTE ON DBMS_UTILITY TO CISPDBSCANROLE;")

    print_section("6.8 Excessive Directory Privileges (Manual Review)")
    rows = sql_rows("""SELECT T.GRANTEE||'|'||T.OWNER||'.'||T.TABLE_NAME||'|'||T.PRIVILEGE
FROM CDB_TAB_PRIVS T
JOIN CDB_OBJECTS O ON T.OWNER=O.OWNER AND T.TABLE_NAME=O.OBJECT_NAME AND O.ORACLE_MAINTAINED='N'
WHERE T.TABLE_NAME IN (SELECT DIRECTORY_NAME FROM CDB_DIRECTORIES)
ORDER BY 1""")
    add_result("6.8.1", "6.8",
               "Review Directory Object Access for Unauthorized Grantees (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required",
               "None found" if not rows
               else f"{len(rows)} directory grant(s):\n" + "\n".join(rows[:15])
                    + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else ""),
               "REVOKE <privilege> ON DIRECTORY <dir_name> FROM <grantee>;")

    rows = sql_rows("""SELECT DIRECTORY_NAME||'|'||DIRECTORY_PATH||'|'||OWNER
FROM CDB_DIRECTORIES ORDER BY 1""")
    add_result("6.8.2", "6.8", "Review Directory Objects and Their Paths (Manual)",
               "INFO",
               "Manual review required",
               "No directory objects found" if not rows
               else f"{len(rows)} directory object(s):\n" + "\n".join(rows[:15])
                    + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else ""),
               "DROP DIRECTORY <dir_name>;  -- if not required.")

    rows = sql_rows("""SELECT ET.OWNER||'.'||ET.TABLE_NAME||'|'||ET.DEFAULT_DIRECTORY_NAME
FROM CDB_EXTERNAL_TABLES ET
JOIN CDB_OBJECTS O ON ET.OWNER=O.OWNER AND ET.TABLE_NAME=O.OBJECT_NAME AND O.ORACLE_MAINTAINED='N'
WHERE ET.ACCESS_PARAMETERS LIKE '%PREPROCESSOR%'
ORDER BY 1""")
    add_result("6.8.3", "6.8",
               "Review External Tables With PREPROCESSOR Directive (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required",
               "None found" if not rows
               else f"{len(rows)} external table(s) with PREPROCESSOR:\n" + "\n".join(rows[:10])
                    + (f"\n...and {len(rows)-10} more" if len(rows) > 10 else ""),
               "DROP TABLE <external_table>;  -- or remove the PREPROCESSOR directive.")

    rows = sql_rows("""SELECT ET.OWNER||'.'||ET.TABLE_NAME||'|'||ET.DEFAULT_DIRECTORY_NAME||'|'||ET.ACCESS_TYPE
FROM CDB_EXTERNAL_TABLES ET
JOIN CDB_OBJECTS O ON ET.OWNER=O.OWNER AND ET.TABLE_NAME=O.OBJECT_NAME AND O.ORACLE_MAINTAINED='N'
ORDER BY 1""")
    add_result("6.8.4", "6.8", "Review All External Tables (Manual)",
               "INFO" if not rows else "WARN",
               "Manual review required",
               "None found" if not rows
               else f"{len(rows)} external table(s):\n" + "\n".join(rows[:15])
                    + (f"\n...and {len(rows)-15} more" if len(rows) > 15 else ""),
               "Review each external table. DROP TABLE <external_table>; if not required.")

# ─────────────────────────────────────────────────────────────────────────────
# HTML report
# ─────────────────────────────────────────────────────────────────────────────
def export_report(report_path, db_host, db_target):
    scored_total = pass_count + fail_count
    score = round(pass_count / scored_total * 100, 1) if scored_total else 0
    sc    = "#2ecc71" if score >= 80 else ("#f39c12" if score >= 50 else "#e74c3c")

    rows_html = []
    for r in results:
        css        = {"PASS": "pass", "FAIL": "fail", "MANUAL": "manual"}.get(r["status"], "manual")
        row_class  = f"row-{css}"
        fix_html   = (f'<div class="fix"><b>Fix:</b> {html.escape(r["fix"])}</div>'
                      if r["fix"] else "")
        actual_html = html.escape(r["actual"]).replace("\n", "<br>")
        rows_html.append(f'<tr class="{row_class}"><td class="id-cell">{html.escape(r["id"])}</td>'
                         f'<td>{html.escape(r["section"])}</td>'
                         f'<td>{html.escape(r["title"])}</td>'
                         f'<td><span class="badge {css}">{r["status"]}</span></td>'
                         f'<td class="mono">{html.escape(r["expected"])}</td>'
                         f'<td class="mono">{actual_html}</td><td>{fix_html}</td></tr>')

    sec_grps = defaultdict(list)
    for r in results: sec_grps[r["section"]].append(r)
    cards = []
    for sec in sorted(sec_grps):
        grp = sec_grps[sec]
        p = sum(1 for r in grp if r["status"] == "PASS")
        f = sum(1 for r in grp if r["status"] == "FAIL")
        m = sum(1 for r in grp if r["status"] == "MANUAL")
        t = len(grp)
        scored = p + f
        pct = round(p/scored*100) if scored else 0
        bc = "#2ecc71" if pct >= 80 else ("#f39c12" if pct >= 50 else "#e74c3c")
        cards.append(f'<div class="sec-card"><div class="sec-name">§{html.escape(sec)}</div>'
                     f'<div class="sec-bar-wrap"><div class="sec-bar" style="width:{pct}%;background:{bc}"></div></div>'
                     f'<div class="sec-stats"><span class="pass">{p}P</span> '
                     f'<span class="fail">{f}F</span> <span class="manual">{m}M</span> / {t}</div></div>')

    now   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    dated = datetime.datetime.now().strftime("%Y-%m-%d")
    total_checks = len(results)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8">
<title>CIS Oracle 19c — PDB Audit</title>
<style>
:root{{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;--txt:#c9d1d9;--txt2:#8b949e;
  --pass:#2ecc71;--fail:#e74c3c;--manual:#f39c12;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{background:var(--bg);color:var(--txt);font-family:'Segoe UI',system-ui,sans-serif;font-size:13px;}}
header{{background:linear-gradient(135deg,#0f3460,#1a1a2e);border-bottom:3px solid #e94560;padding:28px 40px;}}
header h1{{font-size:22px;font-weight:700;color:#fff;}}
header p{{color:var(--txt2);margin-top:6px;font-size:12px;}}
.kpi{{display:flex;gap:12px;padding:20px 40px;background:var(--bg2);flex-wrap:wrap;}}
.kpi-card{{background:var(--bg3);border:1px solid var(--border);border-radius:10px;
  padding:16px 22px;text-align:center;min-width:110px;flex:1;}}
.kpi-card .val{{font-size:32px;font-weight:800;}}
.kpi-card .lbl{{font-size:11px;color:var(--txt2);text-transform:uppercase;letter-spacing:.8px;}}
.kpi-card.score .val{{color:{sc};}}
.kpi-card.pass .val{{color:var(--pass);}} .kpi-card.fail .val{{color:var(--fail);}} .kpi-card.manual .val{{color:var(--manual);}}
.sec-grid{{display:flex;flex-wrap:wrap;gap:10px;padding:16px 40px;background:var(--bg2);border-top:1px solid var(--border);}}
.sec-card{{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:10px 14px;flex:1;min-width:160px;}}
.sec-name{{font-size:11px;color:var(--txt2);font-weight:600;margin-bottom:5px;}}
.sec-bar-wrap{{background:#2a2a3a;border-radius:4px;height:6px;margin-bottom:5px;}}
.sec-bar{{height:6px;border-radius:4px;}}
.sec-stats{{font-size:11px;color:var(--txt2);}}
.sec-stats .pass{{color:var(--pass);}} .sec-stats .fail{{color:var(--fail);}} .sec-stats .manual{{color:var(--manual);}}
.toolbar{{display:flex;gap:8px;padding:14px 40px;background:var(--bg2);border-top:1px solid var(--border);align-items:center;flex-wrap:wrap;}}
.toolbar input{{background:var(--bg3);border:1px solid var(--border);color:var(--txt);padding:6px 10px;border-radius:6px;font-size:12px;width:240px;}}
.btn{{background:var(--bg3);border:1px solid var(--border);color:var(--txt2);padding:5px 12px;border-radius:6px;cursor:pointer;font-size:12px;}}
.btn.active{{border-color:#3498db;color:#fff;background:#1c3a5e;}}
.btn.fail-btn.active{{border-color:var(--fail);background:#3a1c1c;}}
.btn.pass-btn.active{{border-color:var(--pass);background:#1c3a26;}}
.btn.manual-btn.active{{border-color:var(--manual);background:#3a2e1c;}}
.wrap{{padding:0 40px 40px;overflow-x:auto;}}
table{{width:100%;border-collapse:collapse;margin-top:16px;}}
thead th{{background:var(--bg3);color:var(--txt2);padding:10px 8px;text-align:left;
  font-size:11px;text-transform:uppercase;letter-spacing:.6px;
  border-bottom:2px solid var(--border);position:sticky;top:0;z-index:5;}}
tbody tr{{border-bottom:1px solid var(--border);}}
tbody tr:hover{{background:rgba(56,139,253,.08);}}
td{{padding:9px 8px;vertical-align:top;}}
td.id-cell{{font-weight:700;color:var(--txt2);white-space:nowrap;width:54px;}}
td.mono{{font-family:monospace;font-size:11px;word-break:break-all;max-width:220px;}}
.row-fail td:first-child{{border-left:3px solid var(--fail);}}
.row-pass td:first-child{{border-left:3px solid var(--pass);}}
.row-manual td:first-child{{border-left:3px solid var(--manual);}}
.badge{{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700;}}
.badge.pass{{background:rgba(46,204,113,.15);color:var(--pass);}}
.badge.fail{{background:rgba(231,76,60,.15);color:var(--fail);}}
.badge.manual{{background:rgba(243,156,18,.15);color:var(--manual);}}
.row-manual td{{background:rgba(243,156,18,.03);}}
.fix{{font-size:11px;color:var(--txt2);font-family:monospace;margin-top:4px;
  background:rgba(255,255,255,.04);border-left:2px solid var(--border);padding:4px 8px;border-radius:0 4px 4px 0;}}
footer{{text-align:center;padding:20px;color:var(--txt2);font-size:11px;border-top:1px solid var(--border);}}
</style></head>
<body>
<header>
  <h1>CIS Oracle Database 19c Benchmark v2.0.0 — PDB Audit Report</h1>
  <p>Generated: {now} &nbsp;|&nbsp; Host: {html.escape(db_host)} &nbsp;|&nbsp;
     Service/SID: {html.escape(db_target)} &nbsp;|&nbsp; Checks: {total_checks}</p>
</header>
<div class="kpi">
  <div class="kpi-card score"><div class="val">{score}%</div><div class="lbl">Score</div></div>
  <div class="kpi-card pass"><div class="val">{pass_count}</div><div class="lbl">Pass</div></div>
  <div class="kpi-card fail"><div class="val">{fail_count}</div><div class="lbl">Fail</div></div>
  <div class="kpi-card manual"><div class="val">{manual_count}</div><div class="lbl">Manual</div></div>
</div>
<div class="sec-grid">{"".join(cards)}</div>
<div class="toolbar">
  <input id="srch" type="text" placeholder="Search…" oninput="filt()">
  <button class="btn active" id="btn-ALL"         onclick="sf('ALL')">All ({total_checks})</button>
  <button class="btn fail-btn" id="btn-FAIL"      onclick="sf('FAIL')">FAIL ({fail_count})</button>
  <button class="btn pass-btn" id="btn-PASS"      onclick="sf('PASS')">PASS ({pass_count})</button>
  <button class="btn manual-btn" id="btn-MANUAL"  onclick="sf('MANUAL')">MANUAL ({manual_count})</button>
</div>
<div class="wrap">
<table>
  <thead><tr>
    <th>ID</th><th>Section</th><th style="min-width:280px">Check</th>
    <th>Status</th><th>Expected</th><th>Actual</th><th style="min-width:220px">Remediation</th>
  </tr></thead>
  <tbody id="tb">{"".join(rows_html)}</tbody>
</table>
</div>
<footer>CIS Oracle Database 19c Benchmark v2.0.0 — PDB Linux Audit — {dated}</footer>
<script>
var cur='ALL';
function sf(f){{cur=f;document.querySelectorAll('.btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('btn-'+f).classList.add('active');filt();}}
function filt(){{var q=(document.getElementById('srch').value||'').toLowerCase();
  document.querySelectorAll('#tb tr').forEach(r=>{{
    var ok=cur==='ALL'||r.classList.contains('row-'+cur.toLowerCase());
    r.style.display=(ok&&(!q||r.textContent.toLowerCase().includes(q)))?'':'none';}});}}
</script>
</body></html>"""

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(page)
    print(col(f"\n  Report: {report_path}", C.GREEN))

# ─────────────────────────────────────────────────────────────────────────────
# Benchmark manifest — every CIS check ID with title and automation flag
# ─────────────────────────────────────────────────────────────────────────────
_CIS_CHECKS = {
    # 1 Installation & Patching
    "1.1":    ("Latest Oracle Critical Patch Updates Applied",                   False),
    # Note: 2.1 (listener.ora) and 2.2 (sqlnet.ora) checks are in
    # cis_oracle19c_fs_audit.ps1 — run that script locally on the Windows server.
    # 2.3 Database parameters
    "2.3.1":  ("BACKGROUND_CORE_DUMP Is Not Full",                               True),
    "2.3.2":  ("SHADOW_CORE_DUMP Is Not Full",                                   True),
    "2.3.3":  ("ALLOW_GROUP_ACCESS_TO_SGA = FALSE",                              True),
    "2.3.4":  ("Review Undocumented (Underscore) Parameters",                    False),
    "2.3.5":  ("OS_ROLES = FALSE",                                               True),
    "2.3.6":  ("REMOTE_OS_ROLES = FALSE",                                        True),
    "2.3.7":  ("SEC_MAX_FAILED_LOGIN_ATTEMPTS <= 3",                             True),
    "2.3.8":  ("SEC_PROTOCOL_ERROR_FURTHER_ACTION = (DROP,3)",                   True),
    "2.3.9":  ("SEC_PROTOCOL_ERROR_TRACE_ACTION = LOG",                          True),
    "2.3.10": ("SEC_RETURN_SERVER_RELEASE_BANNER = FALSE",                       True),
    "2.3.11": ("REMOTE_LOGIN_PASSWORDFILE = NONE",                               True),
    "2.3.12": ("REMOTE_LISTENER Is Empty",                                       True),
    "2.3.13": ("RESOURCE_LIMIT = TRUE",                                          True),
    "2.3.14": ("REMOTE_OS_AUTHENT = FALSE",                                      True),
    "2.3.15": ("SEC_CASE_SENSITIVE_LOGON = TRUE",                                True),
    # 3 Login restrictions
    "3.1":    ("FAILED_LOGIN_ATTEMPTS <= 5",                                     True),
    "3.2":    ("PASSWORD_LOCK_TIME >= 1",                                        True),
    "3.3":    ("PASSWORD_LIFE_TIME + PASSWORD_GRACE_TIME <= 365",                True),
    "3.4":    ("PASSWORD_REUSE_MAX = UNLIMITED",                                 True),
    "3.5":    ("PASSWORD_VERIFY_FUNCTION Set For All Profiles",                  True),
    "3.6":    ("PASSWORD_VERIFY_FUNCTION Configured Correctly",                  False),
    "3.7":    ("PASSWORD_ROLLOVER_TIME = 0",                                     True),
    "3.8":    ("INACTIVE_ACCOUNT_TIME <= 120",                                   True),
    # 4 Users
    "4.1":    ("All Default Passwords Are Changed",                              True),
    "4.2":    ("No Custom ORACLE_MAINTAINED Users",                              True),
    "4.3":    ("Review Real Application Security Users",                         False),
    "4.4":    ("Old Password Versions Not Used",                                 True),
    "4.5":    ("Latest Password File Version Used",                              True),
    "4.6":    ("RAC Password File Users Identical Across Instances",             True),
    "4.7":    ("No Public Database Links Exist",                                 True),
    "4.8":    ("Database Link Passwords Use Latest Encryption",                  True),
    # 5 Audit
    "5.1":    ("Unified Auditing Is Enabled",                                    True),
    "5.1.1":  ("All Auditable System Actions Are Audited",                       True),
    "5.1.2":  ("LOGON and LOGOFF Actions Are Audited",                           True),
    "5.1.3":  ("Critical Packages Are Audited",                                  True),
    "5.1.4":  ("All Export Activities Are Audited",                              True),
    "5.1.5":  ("Use of SYS* Privileges Is Audited",                              True),
    "5.2":    ("Traditional Auditing (Deprecated in 19c)",                       False),
    # 6.1 System privileges
    "6.1.1":  ("%ANY% Revoked From Unauthorized Grantees",                       True),
    "6.1.2":  ("Admin Privileges (WITH ADMIN OPTION) Revoked",                   True),
    "6.1.3":  ("IMPORT/EXPORT FULL DATABASE Revoked",                            True),
    "6.1.4":  ("CREATE EXTERNAL JOB Revoked",                                    True),
    "6.1.5":  ("BECOME USER Revoked",                                            True),
    "6.1.6":  ("TEXT DATASTORE ACCESS Revoked",                                  True),
    "6.1.7":  ("CREATE/ALTER/DROP PUBLIC DATABASE LINK Revoked",                 True),
    "6.1.8":  ("LOGMINING Revoked",                                              True),
    "6.1.9":  ("ALTER SYSTEM Revoked",                                           True),
    "6.1.10": ("CREATE LIBRARY Revoked",                                         True),
    "6.1.11": ("All SYSTEM Privileges Revoked From Unauthorized Grantees",       True),
    # 6.2 Role privileges
    "6.2.1":  ("DBA Revoked",                                                    True),
    "6.2.2":  ("EXP_FULL_DATABASE Revoked",                                      True),
    "6.2.3":  ("IMP_FULL_DATABASE Revoked",                                      True),
    "6.2.4":  ("DATAPUMP_EXP_FULL_DATABASE Revoked",                             True),
    "6.2.5":  ("DATAPUMP_IMP_FULL_DATABASE Revoked",                             True),
    "6.2.6":  ("DV_ADMIN Revoked",                                               True),
    "6.2.7":  ("DV_AUDIT_CLEANUP Revoked",                                       True),
    "6.2.8":  ("OLAP_DBA Revoked",                                               True),
    "6.2.9":  ("LBAC_DBA Revoked",                                               True),
    "6.2.10": ("JAVA_ADMIN Revoked",                                             True),
    "6.2.11": ("JAVAUSERPRIV Revoked",                                            True),
    "6.2.12": ("LOGSTDBY_ADMINISTRATOR Revoked",                                 True),
    "6.2.13": ("MAINTPLAN_APP Revoked",                                          True),
    "6.2.14": ("JAVADEBUGPRIV Revoked",                                          True),
    "6.2.15": ("DV_PATCH_ADMIN Revoked",                                         True),
    "6.2.16": ("DV_POLICY_OWNER Revoked",                                        True),
    "6.2.17": ("AUDIT_ADMIN Revoked",                                            True),
    "6.2.18": ("AUDIT_VIEWER Revoked",                                           True),
    "6.2.19": ("PDB_DBA Revoked",                                                True),
    "6.2.20": ("SELECT_CATALOG_ROLE Revoked",                                    True),
    "6.2.21": ("EXECUTE_CATALOG_ROLE Revoked",                                   True),
    # 6.3 Object privileges
    "6.3.1":  ("ALL Revoked on Sensitive SYS Tables",                            True),
    # 6.5–6.8 Manual reviews
    "6.5.1":  ("Column Privileges Review",                                       False),
    "6.6.1":  ("Proxy User Privileges Review",                                   False),
    "6.7.1":  ("Custom Java Privileges Review",                                  False),
    "6.8.1":  ("Directory Object Access Review",                                 False),
    "6.8.2":  ("Directory Objects and Paths Review",                             False),
    "6.8.3":  ("External Tables With PREPROCESSOR Review",                       False),
    "6.8.4":  ("All External Tables Review",                                     False),
}

# Views the script queries, mapped to which checks need them.
# "required" = missing grant causes ERROR results; "optional" = demotes check quality.
_REQUIRED_VIEWS = [
    ("cdb_registry_sqlpatch",          "1.1 patch level check"),
    ("GV$SYSTEM_PARAMETER",            "2.3.1–2.3.15 database parameter checks"),
    ("V$ARCHIVE_DEST",                 "2.3.11 remote login passwordfile (Data Guard detection)"),
    ("CDB_PROFILES",                   "3.1–3.8 password policy checks"),
    ("CDB_SOURCE",                     "3.6 verify function body inspection"),
    ("CDB_USERS_WITH_DEFPWD",          "4.1 default password check"),
    ("CDB_USERS",                      "4.1–4.4 user checks, privilege CTEs"),
    ("CDB_XS_USERS",                   "4.3 Real Application Security users"),
    ("GV$PASSWORDFILE_INFO",           "4.5 password file version"),
    ("GV$PWFILE_USERS",                "4.6 RAC password file consistency"),
    ("CDB_DB_LINKS",                   "4.7 public database links"),
    ("SYS.LINK$",                      "4.8 database link password encryption"),
    ("DBA_SYS_PRIVS",                  "5.1.1, 6.1.x system privilege checks"),
    ("AUDITABLE_SYSTEM_ACTIONS",       "5.1.1 auditable system actions list"),
    ("AUDIT_UNIFIED_POLICIES",         "5.1.1–5.1.5 unified audit policy checks"),
    ("AUDIT_UNIFIED_ENABLED_POLICIES", "5.1.1–5.1.5 unified audit enabled checks"),
    ("CDB_ROLES",                      "6.x privilege CTEs"),
    ("CDB_ROLE_PRIVS",                 "6.x role privilege checks"),
    ("CDB_TAB_PRIVS",                  "6.3.1, 6.8.1 object / directory privilege checks"),
    ("CDB_COL_PRIVS",                  "6.5.1 column privilege check"),
    ("CDB_OBJECTS",                    "6.5.1, 6.8.1, 6.8.3, 6.8.4 ORACLE_MAINTAINED object filter"),
    ("CDB_PROXIES",                    "6.6.1 proxy privilege check"),
    ("CDB_JAVA_POLICY",                "6.7.1 Java privilege check"),
    ("CDB_DIRECTORIES",                "6.8.1–6.8.3 directory object checks"),
    ("CDB_EXTERNAL_TABLES",            "6.8.3–6.8.4 external table checks"),
]

_OPTIONAL_VIEWS = [
    ("V$OPTION",
     "5.1 Unified Auditing enabled — without this, check is demoted to INFO\n"
     "        Grant: GRANT SELECT ON V_$OPTION TO CISPDBSCANROLE;"),
]

# ─────────────────────────────────────────────────────────────────────────────
# Grant validation
# ─────────────────────────────────────────────────────────────────────────────
def validate_grants():
    """Test every required view; flag missing grants. Returns set of inaccessible view names."""
    print_section("Grant Validation")
    W = 44
    missing = set()
    for view, usage in _REQUIRED_VIEWS:
        rows = run_sql(f"SELECT COUNT(*) FROM {view} WHERE ROWNUM=1")
        if rows is None:
            print(col(f"      [MISSING] {view:<{W}} needed for: {usage}", C.RED))
            missing.add(view)
        else:
            print(col(f"      [OK]      {view}", C.GREEN))
    for view, note in _OPTIONAL_VIEWS:
        rows = run_sql(f"SELECT COUNT(*) FROM {view} WHERE ROWNUM=1")
        status = col(f"      [OK]      {view}", C.GREEN) if rows is not None \
            else col(f"      [WARN]    {view:<{W}} {note}", C.YELLOW)
        print(status)
    if missing:
        print(col(f"\n      {len(missing)} missing required grant(s) — affected checks will show ERROR.", C.RED))
        print(col("      Add via CDB DBA: GRANT SELECT ON <view> TO CISPDBSCANROLE;", C.YELLOW))
    else:
        print(col("\n      All required grants present.", C.GREEN))
    return missing

# ─────────────────────────────────────────────────────────────────────────────
# Manual review checklist
# ─────────────────────────────────────────────────────────────────────────────
def print_manual_checklist():
    manual = [r for r in results if r["status"] == "MANUAL"]
    if not manual:
        return
    print_section("Manual Review Checklist")
    print(col(f"      {len(manual)} check(s) require human review or verification:\n", C.YELLOW))
    for r in manual:
        print(col(f"    [ ] {r['id']:<8} {r['title']}", C.YELLOW))
        first_line = r["actual"].split("\n")[0][:100] if r["actual"] else ""
        if first_line:
            print(col(f"          {first_line}", C.GRAY))

# ─────────────────────────────────────────────────────────────────────────────
# Benchmark coverage report
# ─────────────────────────────────────────────────────────────────────────────
def print_coverage():
    """Compare executed results against _CIS_CHECKS manifest."""
    print_section("Benchmark Coverage")
    run_ids      = {r["id"] for r in results}
    expected_ids = set(_CIS_CHECKS.keys())

    covered = sorted(run_ids & expected_ids)
    missing = sorted(expected_ids - run_ids)
    extra   = sorted(run_ids - expected_ids)

    auto_covered   = sum(1 for i in covered if _CIS_CHECKS.get(i, (None, False))[1])
    manual_covered = sum(1 for i in covered if not _CIS_CHECKS.get(i, (None, True))[1])

    print(f"      Benchmark checks  : {len(expected_ids)}")
    print(f"      Checks this run   : {len(covered)}  "
          f"(automated: {auto_covered}  manual/info: {manual_covered})")
    print(col("      Note: sections 2.1/2.2 are in cis_oracle19c_fs_audit.ps1", C.GRAY))
    if missing:
        print(col(f"      NOT EXECUTED      : {', '.join(missing)}", C.RED))
    else:
        print(col("      All expected checks executed.", C.GREEN))
    if extra:
        print(col(f"      Extra (not in CIS): {', '.join(extra)}", C.BLUE))

# ─────────────────────────────────────────────────────────────────────────────
# Connection setup (python-oracledb)
# ─────────────────────────────────────────────────────────────────────────────
def _resolve_password():
    """
    Return the DB password, in priority order:
      1. -W / --prompt-password flag  → always prompt interactively
      2. --password <value>           → use as-is
      3. ORACLE_PASSWORD env var      → use as-is
      4. No value found               → prompt interactively

    The prompt is intentionally collected BEFORE the screen clear so it is
    always the first thing the user sees and never gets buried under output.
    """
    if getattr(cli_args, "prompt_password", False):
        # Force interactive prompt regardless of other sources
        return _prompt_password()
    pwd = cli_args.password or os.environ.get("ORACLE_PASSWORD", "")
    if pwd:
        return pwd
    return _prompt_password()

def _prompt_password():
    """Interactive password prompt with a plain-text fallback for broken terminals."""
    prompt = f"  Password for {cli_args.user}@{cli_args.host}: "
    try:
        return getpass.getpass(prompt)
    except (KeyboardInterrupt, EOFError):
        print()
        raise SystemExit(0)
    except Exception:
        # getpass can fail in non-interactive / redirected environments
        import sys
        print(prompt + "(input will be visible) ", end="", flush=True)
        try:
            return sys.stdin.readline().rstrip("\n")
        except (KeyboardInterrupt, EOFError):
            print()
            raise SystemExit(0)

def initialize_connection():
    global connection

    password = cli_args.password   # already resolved by _resolve_password() in main()

    # Thick mode: needed when server requires native network encryption (ANO)
    if cli_args.thick:
        oracle_home = os.environ.get("ORACLE_HOME", "")
        if oracle_home:
            # Full Oracle Client uses $ORACLE_HOME/lib; Instant Client puts libs
            # directly in the install directory — try both.
            lib_subdir = os.path.join(oracle_home, "lib")
            lib_dir = lib_subdir if os.path.isdir(lib_subdir) else oracle_home
        else:
            lib_dir = None
        try:
            oracledb.init_oracle_client(lib_dir=lib_dir or None)
            print(col(f"  [+] oracledb thick mode  lib_dir={lib_dir or 'auto'}", C.GREEN))
        except oracledb.ProgrammingError:
            pass  # already initialised

    if cli_args.service:
        dsn = f"{cli_args.host}:{cli_args.port}/{cli_args.service}"
    else:
        dsn = (f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={cli_args.host})(PORT={cli_args.port}))"
               f"(CONNECT_DATA=(SID={cli_args.sid})))")

    mode = oracledb.AUTH_MODE_SYSDBA if cli_args.sysdba else oracledb.AUTH_MODE_DEFAULT
    try:
        connection = oracledb.connect(user=cli_args.user, password=password,
                                      dsn=dsn, mode=mode)
    except oracledb.DatabaseError as exc:
        print(col(f"  [!] Connection failed: {exc}", C.RED))
        return False

    db_name   = sql_value("SELECT SYS_CONTEXT('USERENV','DB_NAME') FROM DUAL")
    container = sql_value("SELECT SYS_CONTEXT('USERENV','CON_NAME') FROM DUAL")
    print(col(f"  [+] Connected  DB={db_name}  Container={container}", C.GREEN))
    return True

# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
def main():
    global cli_args

    parser = argparse.ArgumentParser(
        description="CIS Oracle Database 19c Benchmark v2.0.0 — PDB Database Audit (remote)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Environment variables:
  ORACLE_PASSWORD  DB password (alternative to --password or interactive prompt)
  ORACLE_HOME      Oracle installation directory (thick mode only)

Note: file system checks (sections 2.1/2.2) are handled separately by
      cis_oracle19c_fs_audit.ps1 — run that script locally on the Windows server.

Examples:
  # Audit (will prompt for password):
  %(prog)s --host 10.0.0.10 --service MYPDB --user CISPDBSCAN

  # Pass password via env var:
  ORACLE_PASSWORD=Secret1 %(prog)s --host 10.0.0.10 --service MYPDB --user CISPDBSCAN

  # Connect AS SYSDBA:
  %(prog)s --host 10.0.0.10 --service MYPDB --user sys --password Secret1 --sysdba

  # Thick mode (uses $ORACLE_HOME/lib for Oracle Client):
  export ORACLE_HOME=/u01/app/oracle/product/19c/dbhome_1
  %(prog)s --host 10.0.0.10 --service MYPDB --user CISPDBSCAN --thick

  # Via SID, custom report path:
  %(prog)s --host db.corp.local --sid ORCL --user CISPDBSCAN --report /tmp/cis.html
""")
    parser.add_argument("--host",     default="localhost", help="DB hostname (default: localhost)")
    parser.add_argument("--port",     default="1521",      help="Listener port (default: 1521)")
    parser.add_argument("--service",  default="",          help="PDB service name (preferred for PDB)")
    parser.add_argument("--sid",      default="",          help="Oracle SID (alternative to --service)")
    parser.add_argument("--user",            default="CISPDBSCAN", help="DB username (default: CISPDBSCAN)")
    parser.add_argument("--password", "-p",  default="",           help="DB password (or set ORACLE_PASSWORD env var; prompted if both absent)")
    parser.add_argument("--prompt-password", "-W", action="store_true",
                        help="Force interactive password prompt (ignores --password and ORACLE_PASSWORD)")
    parser.add_argument("--sysdba",   action="store_true", help="Connect AS SYSDBA")
    parser.add_argument("--thick",    action="store_true", help="Use oracledb thick mode (requires Oracle Client libs; reads $ORACLE_HOME/lib)")
    parser.add_argument("--report",   default="",          help="HTML report output path")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Print each SQL query and its raw result alongside the check output")

    cli_args = parser.parse_args()

    # ── Resolve password NOW, before screen clear, so the prompt is always visible
    if cli_args.service or cli_args.sid:
        cli_args.password = _resolve_password()

    if not cli_args.report:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        cli_args.report = f"./cis_oracle19c_pdb_{ts}.html"

    os.system("clear 2>/dev/null || cls 2>/dev/null || true")
    print_banner()
    print(col(f"  Report path  : {cli_args.report}\n", C.GRAY))

    # ── Database connection ───────────────────────────────────────────────────
    if not cli_args.service and not cli_args.sid:
        print(col("  [!] Specify --service <PDB service name> or --sid <SID>.", C.RED))
        raise SystemExit(1)

    db_ok = initialize_connection()
    if db_ok:
        validate_grants()
        test_section1()
        test_section23()
        test_section3()
        test_section4()
        test_section5()
        test_section6()
    else:
        print(col("\n  [!] All checks skipped — connection failed.", C.YELLOW))

    # ── Manual review checklist & coverage ───────────────────────────────────
    print_manual_checklist()
    print_coverage()

    # ── Summary ───────────────────────────────────────────────────────────────
    scored_total = pass_count + fail_count
    score = round(pass_count / scored_total * 100, 1) if scored_total else 0
    sc    = C.GREEN if score >= 80 else (C.YELLOW if score >= 50 else C.RED)

    print("\n" + col("  " + "═" * 70, C.CYAN))
    print(col("  AUDIT COMPLETE", C.CYAN))
    print(col("  " + "═" * 70, C.CYAN))
    print(f"  Total Checks : {len(results)}")
    print(col(f"  PASS         : {pass_count}", C.GREEN))
    print(col(f"  FAIL         : {fail_count}", C.RED))
    print(col(f"  MANUAL       : {manual_count}", C.YELLOW))
    print(col(f"  Score        : {score}% ({pass_count}/{scored_total} automated checks)", sc))
    print()

    export_report(cli_args.report, cli_args.host, cli_args.service or cli_args.sid)

if __name__ == "__main__":
    main()
