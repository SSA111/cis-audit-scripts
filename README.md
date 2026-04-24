# CIS Benchmark Audit Scripts

Read-only audit tools for assessing compliance against CIS (Center for Internet Security) Benchmarks. All scripts generate detailed reports without modifying any system configuration.

---

## Scripts

### 1. `CIS-WS2019-Audit-FINAL.ps1` — Windows Server 2019

**Benchmark**: CIS Microsoft Windows Server 2019 Benchmark v4.0.0

Audits 500+ registry keys, security policy settings, and user rights assignments across L1 (Foundational) and L2 (Enhanced Security) controls. Supports both Domain Controller and Member Server roles.

**Sections covered**:
- Section 2: Account policies, password policy, lockout policy, user rights assignments
- Section 9: Advanced audit policy configuration
- Sections 18–19: Administrative Templates — network, Windows components, Remote Desktop, BitLocker, WinRM, PowerShell, Windows Defender, Windows Update, OneDrive, and more

**Requirements**:
- Windows Server 2019
- PowerShell (run as Administrator)

**Usage**:
```powershell
# L1 Member Server audit (default)
.\CIS-WS2019-Audit-FINAL.ps1

# L1 + L2 Domain Controller audit
.\CIS-WS2019-Audit-FINAL.ps1 -Level 2 -Role DC

# Custom output path
.\CIS-WS2019-Audit-FINAL.ps1 -Level 1 -Role MS -OutputPath "C:\Reports\ws2019-audit.csv"
```

**Parameters**:

| Parameter | Values | Default |
|-----------|--------|---------|
| `-Level` | `1` (L1 only), `2` (L1 + L2) | `1` |
| `-Role` | `DC` (Domain Controller), `MS` (Member Server) | `MS` |
| `-OutputPath` | File path for CSV output | `.\CIS-WS2019-Results-<timestamp>.csv` |

**Output**: CSV file with one row per control — ID, description, expected value, actual value, and status (`PASS` / `FAIL` / `MANUAL` / `SKIP`).

---

### 2. `CIS_Oracle19c_FS_Audit.ps1` — Oracle 19c File System

**Benchmark**: CIS Oracle Database 19c Benchmark v2.0.0 (Sections 2.1 & 2.2)

Audits Oracle network configuration files on Windows for weak cryptography settings and insecure listener configuration.

**Sections covered**:
- Section 2.1 — `listener.ora` (4 checks): extproc, MD5/SHA1 certificate acceptance, weak algorithm allowlist
- Section 2.2 — `sqlnet.ora` (11 checks): weak certificates, logon version, client/server encryption mode, encryption algorithms (AES256), crypto checksum enforcement

Auto-detects `listener.ora` and `sqlnet.ora` from `ORACLE_HOME`, `TNS_ADMIN`, or common Oracle installation paths.

**Requirements**:
- Windows Server with Oracle 19c installed locally
- PowerShell (run as Administrator)

**Usage**:
```powershell
# Auto-detect Oracle config files
.\CIS_Oracle19c_FS_Audit.ps1

# Specify paths explicitly
.\CIS_Oracle19c_FS_Audit.ps1 -ListenerOra "C:\oracle\network\admin\listener.ora" `
                              -SqlnetOra "C:\oracle\network\admin\sqlnet.ora"

# Custom report path
.\CIS_Oracle19c_FS_Audit.ps1 -Report "C:\Reports\oracle-fs-audit.html"
```

**Parameters**:

| Parameter | Description | Default |
|-----------|-------------|---------|
| `-ListenerOra` | Path to `listener.ora` | Auto-detected |
| `-SqlnetOra` | Path to `sqlnet.ora` | Auto-detected |
| `-Report` | HTML report output path | `.\cis_oracle19c_fs_<timestamp>.html` |

**Output**: Interactive HTML report with color-coded pass/fail status, section summaries, filter controls, and remediation guidance per control.

---

### 3. `CIS_Oracle19C_PDB_Audit.py` — Oracle 19c Pluggable Database

**Benchmark**: CIS Oracle Database 19c Benchmark v2.0.0 (Sections 1, 2.3, 3–6)

Connects remotely to an Oracle 19c PDB and runs SQL-based checks against database parameters, user accounts, profiles, and privilege grants.

**Sections covered**:
- Section 1: Patch level verification
- Section 2.3: Database parameters (15 checks) — core dump settings, SGA access, OS authentication, failed login limits, encryption, password rules, resource limits
- Section 3: Connection & login restrictions (8 checks) — failed login attempts, password lock/lifecycle/reuse policies, password verify functions, inactive account time
- Section 4: User security (2 checks) — default password detection, non-Oracle-maintained user validation
- Section 5: Audit and logging
- Section 6: Excessive privileges — system, role, object, column, proxy, Java, and directory privileges held by non-Oracle-maintained users

**Requirements**:
- Python 3.8+
- `pip install oracledb`
- Network access to the Oracle database listener
- A database account with `SELECT` access to the required system views (see minimum-privilege note below)

**Usage**:
```bash
# Basic connection (prompts for password)
python CIS_Oracle19C_PDB_Audit.py --host db.example.com --service MYPDB -W

# Full options
python CIS_Oracle19C_PDB_Audit.py \
    --host db.example.com \
    --port 1521 \
    --service MYPDB \
    --user CISPDBSCAN \
    --prompt-password \
    --report /tmp/oracle-pdb-audit.html

# Connect as SYSDBA (thick mode, requires Oracle Client)
python CIS_Oracle19C_PDB_Audit.py --host localhost --sid ORCL --sysdba --thick

# Use environment variable for password (CI/CD use)
ORACLE_PASSWORD=secret python CIS_Oracle19C_PDB_Audit.py --host db.example.com --service MYPDB
```

**Parameters**:

| Parameter | Description | Default |
|-----------|-------------|---------|
| `--host` | Database hostname | `localhost` |
| `--port` | Listener port | `1521` |
| `--service` | PDB service name (preferred) | — |
| `--sid` | Oracle SID (alternative to `--service`) | — |
| `--user` | Database username | `CISPDBSCAN` |
| `--password` / `-p` | Database password | — |
| `-W` / `--prompt-password` | Prompt for password interactively | — |
| `--sysdba` | Connect AS SYSDBA | — |
| `--thick` | Use thick mode (requires Oracle Client in `ORACLE_HOME/lib`) | thin mode |
| `--report` | HTML report output path | `.\cis_oracle19c_pdb_<timestamp>.html` |
| `-v` / `--verbose` | Print SQL queries and raw results | — |

**Environment variables**:
- `ORACLE_PASSWORD` — database password (alternative to `--password`)
- `ORACLE_HOME` — Oracle Client installation directory (thick mode only)

**Output**: Interactive HTML report with summary cards, filterable results table, pass/fail metrics, benchmark coverage reporting, and a manual review checklist for controls that cannot be automated.

**Minimum-privilege account**: A dedicated read-only scan account is recommended. The script queries views such as `DBA_SYS_PRIVS`, `DBA_ROLE_PRIVS`, `DBA_USERS`, `DBA_PROFILES`, and `CDB_REGISTRY_SQLPATCH`. Grant `SELECT` on these views to avoid running as SYSDBA.

---

## Output Summary

| Script | Output Format | Statuses |
|--------|--------------|----------|
| `CIS-WS2019-Audit-FINAL.ps1` | CSV | PASS, FAIL, MANUAL, SKIP |
| `CIS_Oracle19c_FS_Audit.ps1` | HTML | PASS, FAIL, MANUAL |
| `CIS_Oracle19C_PDB_Audit.py` | HTML | PASS, FAIL, MANUAL |

---

## Notes

- All scripts are **read-only** — they do not modify any system configuration.
- Results are point-in-time snapshots. Re-run after remediation to verify fixes.
- `MANUAL` status indicates controls that require human review and cannot be fully automated.
- These scripts are intended for authorized security assessments only. Ensure you have permission before running against any system.
