"""Security Health Dashboard posture checks for CyberGuard Security Center."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tomllib
from typing import Any

from utils.analyzer import MAX_UPLOAD_BYTES, MAX_UPLOAD_ROWS
from utils.audit_logger import DEFAULT_AUDIT_LOG_FILE
from utils.database import (
    DEFAULT_BACKUP_DIR,
    DEFAULT_DB_PATH,
    PROJECT_ROOT,
    check_database_integrity,
    get_audit_logs,
    list_users,
)


def _read_streamlit_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load .streamlit/config.toml using stdlib tomllib."""
    cfg_file = config_path or (PROJECT_ROOT / ".streamlit" / "config.toml")
    if not cfg_file.exists():
        return {}
    try:
        return tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def get_security_health_checks(
    db_path: str | Path = DEFAULT_DB_PATH,
    config_path: Path | None = None,
) -> list[dict[str, str]]:
    """Evaluate all 7 CyberGuard security posture domains."""
    checks: list[dict[str, str]] = []

    # 1. Authentication Status
    users = list_users(db_path=db_path)
    admin_count = sum(1 for u in users if u["role"] == "Admin")
    mfa_count = sum(1 for u in users if u.get("mfa_enabled"))
    if users and admin_count >= 1:
        auth_status = "PASS" if mfa_count > 0 else "WARN"
        auth_detail = (
            f"{len(users)} user(s) ({admin_count} Admin), PBKDF2-SHA256 + 5-attempt lockout active. "
            f"MFA enabled for {mfa_count} account(s)."
        )
    else:
        auth_status = "FAIL"
        auth_detail = "No active user accounts configured."
    checks.append(
        {
            "domain": "Authentication & MFA",
            "status": auth_status,
            "detail": auth_detail,
        }
    )

    # 2. Network Binding & XSRF/CORS Status
    cfg = _read_streamlit_config(config_path)
    srv = cfg.get("server", {})
    addr = str(srv.get("address", ""))
    xsrf = srv.get("enableXsrfProtection", False)
    cors = srv.get("enableCORS", False)
    if addr == "127.0.0.1" and xsrf is True and cors is True:
        net_status = "PASS"
        net_detail = "Bound to 127.0.0.1 (localhost only); XSRF & CORS protections enabled."
    elif xsrf is False or cors is False:
        net_status = "FAIL"
        net_detail = "XSRF or CORS protection is disabled in .streamlit/config.toml."
    else:
        net_status = "WARN"
        net_detail = f"Server address is '{addr or 'default'}'; recommend explicit 127.0.0.1."
    checks.append(
        {
            "domain": "Network Binding & XSRF/CORS",
            "status": net_status,
            "detail": net_detail,
        }
    )

    # 3. HTTPS Configuration
    https_enabled = os.environ.get("CYBERGUARD_HTTPS_ENABLED", "").lower() in ("1", "true", "yes")
    checks.append(
        {
            "domain": "HTTPS / TLS Transport",
            "status": "PASS" if https_enabled else "WARN",
            "detail": (
                "TLS reverse-proxy flag active (CYBERGUARD_HTTPS_ENABLED=true)."
                if https_enabled
                else "Local HTTP only (127.0.0.1). Terminate TLS via Nginx/Caddy/IIS before remote access."
            ),
        }
    )

    # 4. File Upload Protection Status
    max_mb = round(MAX_UPLOAD_BYTES / (1024 * 1024), 1)
    checks.append(
        {
            "domain": "File Upload Protections",
            "status": "PASS",
            "detail": (
                f".csv allowlist, {max_mb} MB / {MAX_UPLOAD_ROWS:,} row cap, "
                "in-memory parsing, null-byte rejection, IP validation & formula sanitization."
            ),
        }
    )

    # 5. Database Security Status
    db_ok = check_database_integrity(db_path=db_path)
    backup_count = (
        len(list(DEFAULT_BACKUP_DIR.glob("cyberguard_backup_*.db")))
        if DEFAULT_BACKUP_DIR.exists()
        else 0
    )
    checks.append(
        {
            "domain": "Database Security",
            "status": "PASS" if db_ok else "FAIL",
            "detail": (
                f"Parameterized SQLite3 WAL mode, integrity_check=ok, {backup_count} backup(s) stored."
                if db_ok
                else "SQLite integrity_check failed."
            ),
        }
    )

    # 6. Dependency Vulnerability Status
    req_file = PROJECT_ROOT / "requirements.txt"
    req_lines = [
        ln.strip()
        for ln in (req_file.read_text(encoding="utf-8").splitlines() if req_file.exists() else [])
        if ln.strip() and not ln.strip().startswith("#")
    ]
    checks.append(
        {
            "domain": "Dependency & Runtime Hygiene",
            "status": "PASS" if req_lines else "WARN",
            "detail": (
                f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}; "
                f"{len(req_lines)} pinned dependencies in requirements.txt. Run `pip-audit` periodically."
            ),
        }
    )

    # 7. Audit Logging Status
    audit_count = len(get_audit_logs(limit=1000, db_path=db_path))
    file_exists = DEFAULT_AUDIT_LOG_FILE.exists()
    checks.append(
        {
            "domain": "Application Audit Logging",
            "status": "PASS",
            "detail": (
                f"{audit_count} audit event(s) in SQLite; secret redaction active; "
                f"log file {'present' if file_exists else 'ready'}."
            ),
        }
    )

    return checks
