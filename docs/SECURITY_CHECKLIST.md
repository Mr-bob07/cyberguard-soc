# CyberGuard Security Testing Checklist

Use this checklist before releasing or deploying CyberGuard SOC:

- [ ] **Authentication:** Unauthenticated requests are blocked by the login gate.
- [ ] **Lockout:** 5 consecutive failed logins lock the account for 5 minutes.
- [ ] **MFA:** Enabling TOTP MFA requires a valid 6-digit code at sign-in.
- [ ] **Authorization (RBAC):** `Viewer` accounts cannot start/stop `collector.py`, triage alerts, save incident notes, modify settings, create users, or trigger DB backups.
- [ ] **Session Protection:** Idle sessions expire after 30 minutes; **Logout** clears session state and records an audit event.
- [ ] **File Upload Security:** Non-`.csv` files, files `> 10 MB`, files `> 100,000` rows, binary/null-byte files, and invalid IPv4/IPv6 rows are rejected and logged as `UPLOAD_REJECTED`.
- [ ] **CSV Formula Injection:** Cells starting with `=`, `+`, `-`, `@` are neutralized.
- [ ] **Database Security:** All queries use `?` placeholders; `PRAGMA integrity_check` returns `ok`; `create_secure_backup()` produces an integrity-verified backup.
- [ ] **Network Config:** `.streamlit/config.toml` has `address = "127.0.0.1"`, `enableXsrfProtection = true`, `enableCORS = true`.
- [ ] **Audit Logging:** `security_audit_logs` records logins, logouts, rejected uploads, and config changes with zero plaintext passwords or tokens.
- [ ] **Automated Tests:** `.\.venv\Scripts\python.exe -m pytest -v` passes 100%.
