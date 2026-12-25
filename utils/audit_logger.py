"""Application security audit logger for CyberGuard SOC."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re

from utils.database import DEFAULT_DB_PATH, PROJECT_ROOT, insert_audit_log, restrict_file_permissions

DEFAULT_AUDIT_LOG_FILE = PROJECT_ROOT / "data" / "logs" / "security_audit.log"

_SENSITIVE_KV_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|token|secret|api_key|mfa_code|totp)\s*[:=]\s*\S+"
)


def sanitize_log_details(details: str) -> str:
    """Redact any accidental password/token/secret key-value pairs before logging."""
    if not details:
        return ""
    cleaned = details.replace("\r", " ").replace("\n", " ").strip()
    return _SENSITIVE_KV_PATTERN.sub(r"\1=[REDACTED]", cleaned)


def _get_file_logger(log_path: Path = DEFAULT_AUDIT_LOG_FILE) -> logging.Logger:
    """Return a rotating file logger for application security events."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger_name = f"cyberguard.audit.{log_path}"
    logger = logging.getLogger(logger_name)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        handler = RotatingFileHandler(
            log_path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.propagate = False
        restrict_file_permissions(log_path)
    return logger


def log_security_event(
    event_type: str,
    actor: str,
    role: str = "Anonymous",
    outcome: str = "INFO",
    ip_address: str = "127.0.0.1",
    details: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
    log_file: Path | None = DEFAULT_AUDIT_LOG_FILE,
) -> int:
    """Record a security-relevant event to SQLite and rotating audit log file.

    Never records passwords, salts, MFA secrets, or authentication tokens.
    """
    safe_details = sanitize_log_details(details)
    row_id = insert_audit_log(
        event_type=event_type,
        actor=actor or "anonymous",
        role=role or "Anonymous",
        outcome=outcome,
        ip_address=ip_address,
        details=safe_details,
        db_path=db_path,
    )
    if log_file is not None:
        logger = _get_file_logger(log_file)
        logger.info(
            "event=%s actor=%s role=%s outcome=%s ip=%s details=%s",
            event_type,
            actor or "anonymous",
            role or "Anonymous",
            outcome,
            ip_address,
            safe_details,
        )
    return row_id
