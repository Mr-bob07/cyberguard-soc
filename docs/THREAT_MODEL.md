# CyberGuard SOC Threat Model & Known Limitations

## 1. System Assets & Trust Boundaries
- **Assets:** `data/cyberguard.db` (users, password hashes, MFA secrets, security events, alerts, incidents, audit logs), `data/logs/security_audit.log`, and `collector.py` background execution.
- **Trust Boundaries:**
  1. **Browser → Streamlit (`127.0.0.1:8501`):** Untrusted input (login credentials, CSV uploads, search filters, analyst notes).
  2. **Streamlit (`app.py`) → SQLite (`data/cyberguard.db`):** Parameterized queries & RBAC enforcement.
  3. **`collector.py` → PowerShell `Get-WinEvent`:** Fixed command arguments (no user-supplied shell input).

## 2. STRIDE Threat Analysis & Mitigations
| Threat | Vector | Mitigation in CyberGuard |
| :--- | :--- | :--- |
| **Spoofing** | Unauthorized access to dashboard | Login gate, PBKDF2-HMAC-SHA256, 5-attempt lockout, 30m idle timeout, optional TOTP MFA |
| **Tampering** | SQL injection via search/filter inputs | Parameterized `?` SQLite queries and explicit column allowlists |
| **Tampering** | CSV formula injection or oversized uploads | `.csv` allowlist, 10 MB / 100k row limits, in-memory parsing, null-byte check, formula prefix neutralization |
| **Information Disclosure** | Passwords/tokens in logs or stack traces | `audit_logger.py` redacts secret patterns; `app.py` catches unhandled exceptions without exposing tracebacks |
| **Elevation of Privilege** | Viewer starting collector or changing settings | `has_permission(role, ...)` RBAC checks on all Admin actions |
| **Denial of Service** | Massive CSV upload exhausting memory | `nrows=MAX_UPLOAD_ROWS + 1` and byte-size cap before Pandas parsing |

## 3. HTTPS / TLS Requirements
Streamlit does not terminate TLS natively in production. If you expose CyberGuard beyond `127.0.0.1`:
1. Keep Streamlit bound to `127.0.0.1:8501`.
2. Place **Nginx**, **Caddy**, or **IIS** in front of `127.0.0.1:8501` with a valid TLS certificate (HTTPS).
3. Set `CYBERGUARD_HTTPS_ENABLED=true` in the environment so the **Security Health Dashboard** reflects TLS termination.

## 4. Known Limitations
1. **Local SQLite Storage:** Suitable for single-node/small-team SOC deployments; high-concurrency enterprise deployments should migrate to PostgreSQL.
2. **Windows Event Log Privileges:** Live `Security` log collection requires running `collector.py` with Windows Administrator privileges; non-Admin runs fall back to `--simulate` mode.
3. **At-Rest Encryption:** `data/cyberguard.db` relies on OS file permissions (`icacls`/`chmod`) and Windows BitLocker/EFS rather than SQLCipher database-level encryption.
4. **Dependency Scanning:** The Health Dashboard checks `requirements.txt` hygiene; run `pip-audit` in a networked environment for live CVE checks.
