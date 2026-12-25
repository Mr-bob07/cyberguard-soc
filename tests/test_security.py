"""Automated security tests for CyberGuard Security Center."""

from __future__ import annotations

import io
from pathlib import Path
import time

import pytest

from utils.analyzer import LogValidationError, load_and_validate_csv, sanitize_csv_cell
from utils.audit_logger import log_security_event, sanitize_log_details
from utils.auth import (
    authenticate_user,
    ensure_default_users,
    generate_mfa_secret,
    get_current_totp_code,
    has_permission,
    hash_password,
    is_session_expired,
    verify_password,
    verify_totp_code,
)
from utils.database import (
    check_database_integrity,
    create_secure_backup,
    create_user,
    get_audit_logs,
    get_events,
    init_db,
    insert_event,
    update_user_mfa,
)
from utils.security_health import get_security_health_checks


def test_password_hashing_and_verification() -> None:
    hashed = hash_password("StrongPass!2026")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("StrongPass!2026", hashed) is True
    assert verify_password("WrongPass!2026", hashed) is False
    with pytest.raises(ValueError, match="at least 8"):
        hash_password("short")


def test_authentication_lockout_and_mfa(tmp_path: Path) -> None:
    db_file = tmp_path / "auth.db"
    init_db(db_file)
    ensure_default_users(db_file)

    # Valid admin login
    ok, user, _ = authenticate_user("admin", "CyberGuard!Admin2026", db_path=db_file)
    assert ok is True
    assert user is not None
    assert user["role"] == "Admin"

    # Enable MFA on viewer
    secret = generate_mfa_secret()
    update_user_mfa("viewer", secret, True, db_path=db_file)

    ok_no_mfa, _, msg = authenticate_user("viewer", "CyberGuard!Viewer2026", mfa_code="", db_path=db_file)
    assert ok_no_mfa is False
    assert "MFA" in msg

    code = get_current_totp_code(secret)
    assert verify_totp_code(secret, code) is True
    ok_mfa, viewer_obj, _ = authenticate_user("viewer", "CyberGuard!Viewer2026", mfa_code=code, db_path=db_file)
    assert ok_mfa is True
    assert viewer_obj is not None
    assert viewer_obj["role"] == "Viewer"

    # Lockout after 5 failed attempts
    create_user("analyst", hash_password("AnalystPass!99"), role="Viewer", db_path=db_file)
    for _ in range(5):
        ok_bad, _, _ = authenticate_user("analyst", "WrongPassword1", db_path=db_file)
        assert ok_bad is False

    ok_locked, _, lock_msg = authenticate_user("analyst", "AnalystPass!99", db_path=db_file)
    assert ok_locked is False
    assert "locked" in lock_msg.lower()


def test_rbac_and_session_timeout() -> None:
    assert has_permission("Admin", "manage_collector") is True
    assert has_permission("Admin", "backup_db") is True
    assert has_permission("Viewer", "view_dashboard") is True
    assert has_permission("Viewer", "manage_collector") is False
    assert has_permission("Viewer", "modify_settings") is False
    assert has_permission("Viewer", "triage_alerts") is False

    now = time.time()
    assert is_session_expired(now - 100, timeout_minutes=30, now_ts=now) is False
    assert is_session_expired(now - 2000, timeout_minutes=30, now_ts=now) is True


def test_file_upload_security_limits_and_sanitization() -> None:
    # Non-CSV extension rejected
    with pytest.raises(LogValidationError, match="Only .csv files"):
        load_and_validate_csv(io.BytesIO(b"a,b\n1,2\n"), filename="payload.exe")

    # Binary null-byte payload rejected
    with pytest.raises(LogValidationError, match="Binary or null-byte"):
        load_and_validate_csv(io.BytesIO(b"timestamp,username,ip_address,status\x00\n"), filename="bad.csv")

    # Size limit rejected
    with pytest.raises(LogValidationError, match="exceeds the maximum allowed limit"):
        load_and_validate_csv(io.BytesIO(b"x" * 200), filename="big.csv", max_bytes=100)

    # Row limit rejected
    csv_rows = "timestamp,username,ip_address,status\n" + "\n".join(
        f"2026-12-12 10:00:0{i},alice,10.0.0.1,SUCCESS" for i in range(6)
    )
    with pytest.raises(LogValidationError, match="row count exceeds"):
        load_and_validate_csv(io.BytesIO(csv_rows.encode("utf-8")), filename="rows.csv", max_rows=3)

    # CSV formula injection neutralization
    assert sanitize_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("@SUM(1,1)") == "'@SUM(1,1)"


def test_database_sqli_resistance_integrity_and_backup(tmp_path: Path) -> None:
    db_file = tmp_path / "sec.db"
    backup_dir = tmp_path / "backups"
    init_db(db_file)
    insert_event("2026-12-12 10:00:00", 4624, "Successful Logon", "alice", "10.0.0.1", "Security", db_path=db_file)

    # SQL injection attempt in username search returns 0 rows safely
    res = get_events(username="' OR '1'='1", db_path=db_file)
    assert res == []

    assert check_database_integrity(db_file) is True
    backup_path = create_secure_backup(db_path=db_file, backup_dir=backup_dir)
    assert backup_path.exists()
    assert check_database_integrity(backup_path) is True


def test_audit_logging_redacts_secrets_and_health_checks(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    init_db(db_file)
    ensure_default_users(db_file)

    redacted = sanitize_log_details("user=admin password=MySecretPassword token=abc123")
    assert "MySecretPassword" not in redacted
    assert "abc123" not in redacted
    assert "[REDACTED]" in redacted

    log_security_event(
        "SETTINGS_CHANGED",
        actor="admin",
        role="Admin",
        outcome="ALLOW",
        details="Updated threshold; password=LeakedValue",
        db_path=db_file,
        log_file=None,
    )
    logs = get_audit_logs(limit=10, db_path=db_file)
    assert len(logs) == 1
    assert "LeakedValue" not in logs[0]["details"]

    checks = get_security_health_checks(db_path=db_file)
    assert len(checks) == 7
    assert any(c["domain"] == "Network Binding & XSRF/CORS" and c["status"] == "PASS" for c in checks)
