"""Authentication, RBAC authorization, session protection, and TOTP MFA for CyberGuard."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import struct
import time
from typing import Any

from utils.audit_logger import log_security_event
from utils.database import (
    DEFAULT_DB_PATH,
    create_user,
    get_user_by_username,
    list_users,
    update_user_login_state,
)

PBKDF2_ITERATIONS = 260_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5
DEFAULT_SESSION_TIMEOUT_MINUTES = 30

VIEWER_PERMISSIONS: frozenset[str] = frozenset(
    {"view_dashboard", "view_events", "view_reports", "analyze_csv"}
)
ADMIN_PERMISSIONS: frozenset[str] = VIEWER_PERMISSIONS | frozenset(
    {
        "manage_collector",
        "triage_alerts",
        "manage_incidents",
        "modify_settings",
        "manage_security",
        "manage_users",
        "backup_db",
    }
)


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_bytes.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    if not password or not stored_hash:
        return False
    try:
        algo, iter_str, salt_hex, hash_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt_bytes = bytes.fromhex(salt_hex)
        expected_bytes = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt_bytes, iterations
    )
    return hmac.compare_digest(candidate, expected_bytes)


# --- RFC 6238 TOTP MFA (Built-in stdlib) ---


def generate_mfa_secret() -> str:
    """Generate a Base32-encoded 160-bit secret for TOTP authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    """Compute a TOTP code for a given 30-second time counter."""
    key = base64.b32decode(secret.strip().upper(), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def get_current_totp_code(secret: str, at_time: float | None = None) -> str:
    """Return the current 6-digit TOTP code for testing/verification."""
    ts = time.time() if at_time is None else at_time
    return _totp_at(secret, int(ts // 30))


def verify_totp_code(
    secret: str | None, code: str, window: int = 1, at_time: float | None = None
) -> bool:
    """Verify a 6-digit TOTP code allowing +/- `window` 30-second steps."""
    if not secret or not code:
        return False
    clean_code = code.strip().replace(" ", "")
    if not clean_code.isdigit() or len(clean_code) != 6:
        return False
    ts = time.time() if at_time is None else at_time
    current_counter = int(ts // 30)
    try:
        for offset in range(-window, window + 1):
            if hmac.compare_digest(clean_code, _totp_at(secret, current_counter + offset)):
                return True
    except (ValueError, TypeError):
        return False
    return False


def get_totp_uri(username: str, secret: str, issuer: str = "CyberGuardSOC") -> str:
    """Return an otpauth:// URI compatible with Google/Microsoft Authenticator."""
    return f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}&digits=6&period=30"


# --- User Bootstrapping & Authentication ---


def ensure_default_users(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Seed default Admin and Viewer accounts safely under concurrent startup."""
    if list_users(db_path=db_path):
        return
    admin_pw = os.environ.get("CYBERGUARD_ADMIN_PASSWORD", "CyberGuard!Admin2026")
    viewer_pw = os.environ.get("CYBERGUARD_VIEWER_PASSWORD", "CyberGuard!Viewer2026")
    for uname, pw, role in (
        ("admin", admin_pw, "Admin"),
        ("viewer", viewer_pw, "Viewer"),
    ):
        try:
            create_user(
                username=uname,
                password_hash=hash_password(pw),
                role=role,
                db_path=db_path,
            )
        except sqlite3.IntegrityError:
            pass


def authenticate_user(
    username: str,
    password: str,
    mfa_code: str = "",
    ip_address: str = "127.0.0.1",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Authenticate a user with lockout protection and optional TOTP MFA."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        log_security_event(
            "LOGIN_FAILED",
            actor=clean_user or "unknown",
            outcome="DENIED",
            ip_address=ip_address,
            details="Missing username or password.",
            db_path=db_path,
        )
        return False, None, "Username and password are required."

    user = get_user_by_username(clean_user, db_path=db_path)
    if user is None:
        log_security_event(
            "LOGIN_FAILED",
            actor=clean_user,
            outcome="DENIED",
            ip_address=ip_address,
            details="Unknown username.",
            db_path=db_path,
        )
        return False, None, "Invalid username or password."

    now_utc = datetime.now(timezone.utc)
    locked_until = user.get("locked_until")
    if locked_until:
        try:
            lock_dt = datetime.strptime(str(locked_until), "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            if now_utc < lock_dt:
                remaining = max(1, int((lock_dt - now_utc).total_seconds() // 60) + 1)
                log_security_event(
                    "LOGIN_LOCKED",
                    actor=clean_user,
                    role=str(user["role"]),
                    outcome="BLOCKED",
                    ip_address=ip_address,
                    details="Login attempted while account locked.",
                    db_path=db_path,
                )
                return False, None, f"Account locked. Try again in ~{remaining} minute(s)."
        except ValueError:
            pass

    if not verify_password(password, str(user["password_hash"])):
        new_attempts = int(user.get("failed_attempts", 0)) + 1
        lock_str: str | None = None
        if new_attempts >= MAX_FAILED_ATTEMPTS:
            lock_str = (now_utc + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        update_user_login_state(
            clean_user, failed_attempts=new_attempts, locked_until=lock_str, db_path=db_path
        )
        log_security_event(
            "LOGIN_FAILED",
            actor=clean_user,
            role=str(user["role"]),
            outcome="DENIED",
            ip_address=ip_address,
            details=f"Invalid password (attempt {new_attempts}/{MAX_FAILED_ATTEMPTS}).",
            db_path=db_path,
        )
        return False, None, "Invalid username or password."

    if bool(user.get("mfa_enabled")):
        if not verify_totp_code(user.get("mfa_secret"), mfa_code):
            log_security_event(
                "MFA_FAILED",
                actor=clean_user,
                role=str(user["role"]),
                outcome="DENIED",
                ip_address=ip_address,
                details="Invalid or missing 6-digit MFA code.",
                db_path=db_path,
            )
            return False, None, "Valid 6-digit MFA code is required."

    now_str = now_utc.strftime("%Y-%m-%d %H:%M:%S")
    update_user_login_state(
        clean_user,
        failed_attempts=0,
        locked_until=None,
        last_login=now_str,
        db_path=db_path,
    )
    log_security_event(
        "LOGIN_SUCCESS",
        actor=clean_user,
        role=str(user["role"]),
        outcome="ALLOW",
        ip_address=ip_address,
        details="User authenticated successfully.",
        db_path=db_path,
    )
    safe_user = {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "mfa_enabled": bool(user.get("mfa_enabled")),
    }
    return True, safe_user, "Authentication successful."


def has_permission(role: str | None, permission: str) -> bool:
    """Check whether a role grants the requested permission."""
    if role == "Admin":
        return permission in ADMIN_PERMISSIONS
    if role == "Viewer":
        return permission in VIEWER_PERMISSIONS
    return False


def is_session_expired(
    last_activity_ts: float | None,
    timeout_minutes: int = DEFAULT_SESSION_TIMEOUT_MINUTES,
    now_ts: float | None = None,
) -> bool:
    """Return True if the session idle time exceeded timeout_minutes."""
    if last_activity_ts is None:
        return True
    current = time.time() if now_ts is None else now_ts
    return (current - float(last_activity_ts)) > (timeout_minutes * 60)
