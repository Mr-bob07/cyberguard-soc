# CyberGuard SOC Security Policy

## Supported Versions
| Version | Security Support Status |
| :--- | :--- |
| **V3.0 + Security Center** | Actively maintained |
| V1.0 / V2.0 | End-of-life (upgrade to V3.0) |

## Core Security Controls
1. **Authentication & RBAC:** All dashboard access requires authentication (`Admin` or `Viewer` role) using PBKDF2-HMAC-SHA256 password hashing (260,000 iterations), 5-attempt lockout protection, 30-minute idle session timeout, and optional RFC 6238 TOTP MFA.
2. **Upload Hardening:** Only `.csv` files up to 10 MB / 100,000 rows are accepted. Uploads are processed strictly in memory, binary/null-byte payloads are rejected, IPs are validated via `ipaddress`, and string cells are sanitized against CSV formula injection.
3. **Database Protection:** All SQLite queries use parameterized `?` bindings, WAL mode, integrity verification (`PRAGMA integrity_check`), and owner-only file permissions (`icacls` on Windows / `0600` on POSIX).
4. **Network Protection:** Streamlit binds to `127.0.0.1` by default with `enableXsrfProtection = true` and `enableCORS = true`. Remote access must use a TLS/HTTPS reverse proxy.
5. **Audit Logging:** Security events (logins, logouts, rejected uploads, settings changes, collector controls, backups) are recorded without ever logging passwords, salts, MFA secrets, or session tokens.

## Credential Management
- Override default bootstrap passwords before deployment using environment variables:
  - `CYBERGUARD_ADMIN_PASSWORD`
  - `CYBERGUARD_VIEWER_PASSWORD`
- Enable TOTP MFA for all `Admin` accounts in **Security Center**.

## Reporting a Vulnerability
Report suspected vulnerabilities privately to the repository maintainer with reproduction steps, affected file paths, and impact assessment. Do not publish exploit payloads publicly before a fix is released.
