"""SQLite database layer for CyberGuard SOC V3.0."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from typing import Any, Iterator, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "cyberguard.db"
DEFAULT_BACKUP_DIR = PROJECT_ROOT / "data" / "backups"

VALID_SEVERITIES: tuple[str, ...] = ("High", "Medium", "Low")
VALID_ALERT_STATUSES: tuple[str, ...] = (
    "New",
    "Acknowledged",
    "Resolved",
    "False Positive",
)
VALID_ROLES: tuple[str, ...] = ("Admin", "Viewer")


def restrict_file_permissions(file_path: str | Path) -> bool:
    """Restrict file access to the current OS user (best-effort)."""
    path = Path(file_path)
    if not path.exists():
        return False
    try:
        if sys.platform == "win32":
            username = os.environ.get("USERNAME", "")
            if not username:
                return False
            proc = subprocess.run(
                [
                    "icacls",
                    str(path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:F",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            return proc.returncode == 0
        os.chmod(path, 0o600)
        return True
    except OSError:
        return False


def _utc_now_str() -> str:
    """Return current UTC timestamp formatted as ISO-like string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def get_connection(db_path: str | Path = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection configured with WAL mode, foreign keys, and Row factory."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(path_str, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        if path_str != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> Path:
    """Initialize SQLite tables, indexes, and default collector_status row."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                source TEXT NOT NULL,
                raw_details TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
            CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip_address);
            CREATE INDEX IF NOT EXISTS idx_events_username ON events(username);

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('High', 'Medium', 'Low')),
                status TEXT NOT NULL DEFAULT 'New'
                    CHECK (status IN ('New', 'Acknowledged', 'Resolved', 'False Positive')),
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                detection_reason TEXT NOT NULL,
                notes TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip_address);

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                alert_id INTEGER NOT NULL,
                summary TEXT NOT NULL,
                investigation_notes TEXT DEFAULT '',
                analyst_status TEXT NOT NULL DEFAULT 'Open',
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_alert_id ON incidents(alert_id);
            CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(analyst_status);

            CREATE TABLE IF NOT EXISTS collector_status (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                is_running INTEGER NOT NULL DEFAULT 0,
                pid INTEGER DEFAULT NULL,
                last_poll_time TEXT DEFAULT NULL,
                total_collected INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('Admin', 'Viewer')),
                mfa_secret TEXT DEFAULT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                last_login TEXT DEFAULT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

            CREATE TABLE IF NOT EXISTS security_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Anonymous',
                outcome TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                details TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON security_audit_logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_type ON security_audit_logs(event_type);
            CREATE INDEX IF NOT EXISTS idx_audit_actor ON security_audit_logs(actor);
            """
        )
        # Safe schema migration for pre-existing Phase 2 databases
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(collector_status)").fetchall()
        }
        if "pid" not in cols:
            conn.execute("ALTER TABLE collector_status ADD COLUMN pid INTEGER DEFAULT NULL;")
        conn.execute(
            """
            INSERT OR IGNORE INTO collector_status (id, is_running, pid, last_poll_time, total_collected)
            VALUES (1, 0, NULL, NULL, 0);
            """
        )
    if str(db_path) != ":memory:":
        restrict_file_permissions(db_path)
    return Path(db_path)


# --- Events CRUD ---


def insert_event(
    timestamp: str,
    event_id: int,
    event_type: str,
    username: str,
    ip_address: str,
    source: str,
    raw_details: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Insert a single security event and return its new row ID."""
    created_at = _utc_now_str()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO events (
                timestamp, event_id, event_type, username, ip_address, source, raw_details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, int(event_id), event_type, username, ip_address, source, raw_details, created_at),
        )
        return int(cursor.lastrowid)


def insert_events_bulk(
    events: Sequence[dict[str, Any]],
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Bulk-insert a sequence of event dicts and return the number of inserted rows."""
    if not events:
        return 0
    created_at = _utc_now_str()
    rows = [
        (
            str(e["timestamp"]),
            int(e["event_id"]),
            str(e["event_type"]),
            str(e["username"]),
            str(e["ip_address"]),
            str(e["source"]),
            str(e.get("raw_details", "")),
            str(e.get("created_at", created_at)),
        )
        for e in events
    ]
    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO events (
                timestamp, event_id, event_type, username, ip_address, source, raw_details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    return len(rows)


def insert_events_deduplicated(
    events: Sequence[dict[str, Any]],
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Insert only new events not already present (matched by timestamp, event_id, username, ip_address)."""
    if not events:
        return 0
    created_at = _utc_now_str()
    inserted = 0
    with get_connection(db_path) as conn:
        for e in events:
            ts = str(e["timestamp"])
            eid = int(e["event_id"])
            etype = str(e["event_type"])
            user = str(e["username"])
            ip = str(e["ip_address"])
            src = str(e["source"])
            details = str(e.get("raw_details", ""))
            exists = conn.execute(
                """
                SELECT 1 FROM events
                WHERE timestamp = ? AND event_id = ? AND username = ? AND ip_address = ?
                LIMIT 1
                """,
                (ts, eid, user, ip),
            ).fetchone()
            if exists is None:
                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, event_id, event_type, username, ip_address, source, raw_details, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, eid, etype, user, ip, src, details, created_at),
                )
                inserted += 1
    return inserted


def get_events(
    limit: int = 200,
    event_id: int | None = None,
    event_ids: Sequence[int] | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Query stored events ordered by timestamp descending."""
    clauses: list[str] = []
    params: list[Any] = []
    if event_id is not None:
        clauses.append("event_id = ?")
        params.append(int(event_id))
    elif event_ids:
        placeholders = ", ".join("?" for _ in event_ids)
        clauses.append(f"event_id IN ({placeholders})")
        params.extend(int(eid) for eid in event_ids)
    if username:
        clauses.append("LOWER(username) LIKE ?")
        params.append(f"%{username.strip().lower()}%")
    if ip_address:
        clauses.append("ip_address LIKE ?")
        params.append(f"%{ip_address.strip()}%")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM events {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(row) for row in rows]


def get_event_counts_by_id(db_path: str | Path = DEFAULT_DB_PATH) -> dict[int, int]:
    """Return event counts grouped by Windows Event ID."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT event_id, COUNT(*) AS cnt FROM events GROUP BY event_id"
        ).fetchall()
        return {int(row["event_id"]): int(row["cnt"]) for row in rows}


def get_event_count(db_path: str | Path = DEFAULT_DB_PATH) -> int:
    """Return total number of rows in the events table."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
        return int(row["cnt"]) if row else 0


# --- Alerts CRUD ---


def create_alert(
    timestamp: str,
    title: str,
    severity: str,
    username: str,
    ip_address: str,
    detection_reason: str,
    status: str = "New",
    notes: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Create a new SOC alert and return its row ID."""
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {VALID_SEVERITIES}.")
    if status not in VALID_ALERT_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Expected one of {VALID_ALERT_STATUSES}.")

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, title, severity, status, username, ip_address, detection_reason, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, title, severity, status, username, ip_address, detection_reason, notes),
        )
        return int(cursor.lastrowid)


def create_alert_deduplicated(
    timestamp: str,
    title: str,
    severity: str,
    username: str,
    ip_address: str,
    detection_reason: str,
    dedup_window_minutes: int = 15,
    status: str = "New",
    notes: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int | None:
    """Create an alert only if an identical alert does not already exist in the window."""
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {VALID_SEVERITIES}.")
    if status not in VALID_ALERT_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Expected one of {VALID_ALERT_STATUSES}.")

    with get_connection(db_path) as conn:
        existing = conn.execute(
            """
            SELECT id, timestamp FROM alerts
            WHERE title = ? AND ip_address = ? AND username = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
            """,
            (title, ip_address, username),
        ).fetchone()

        if existing is not None:
            try:
                existing_dt = datetime.strptime(str(existing["timestamp"])[:19], "%Y-%m-%d %H:%M:%S")
                new_dt = datetime.strptime(str(timestamp)[:19], "%Y-%m-%d %H:%M:%S")
                diff_seconds = abs((new_dt - existing_dt).total_seconds())
                if diff_seconds <= dedup_window_minutes * 60:
                    return None
            except ValueError:
                if str(existing["timestamp"]) == str(timestamp):
                    return None

        cursor = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, title, severity, status, username, ip_address, detection_reason, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, title, severity, status, username, ip_address, detection_reason, notes),
        )
        return int(cursor.lastrowid)


def get_alert_summary_counts(db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, int]:
    """Return total, severity breakdown, and New (unresolved) alert counts."""
    with get_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        high = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'High'").fetchone()[0]
        medium = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'Medium'").fetchone()[0]
        low = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'Low'").fetchone()[0]
        new_cnt = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'New'").fetchone()[0]
    return {
        "total": int(total),
        "High": int(high),
        "Medium": int(medium),
        "Low": int(low),
        "New": int(new_cnt),
    }


def get_alerts(
    status: str | None = None,
    severity: str | None = None,
    limit: int = 200,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Retrieve alerts with optional status and severity filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(row) for row in rows]


def get_alert_by_id(
    alert_id: int, db_path: str | Path = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    """Fetch a single alert by ID."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
        return dict(row) if row else None


def update_alert_status(
    alert_id: int,
    status: str,
    notes: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    """Update an alert's workflow status (and optionally notes). Returns True if updated."""
    if status not in VALID_ALERT_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Expected one of {VALID_ALERT_STATUSES}.")

    with get_connection(db_path) as conn:
        if notes is not None:
            cursor = conn.execute(
                "UPDATE alerts SET status = ?, notes = ? WHERE id = ?",
                (status, notes, int(alert_id)),
            )
        else:
            cursor = conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (status, int(alert_id)),
            )
        return cursor.rowcount > 0


# --- Incidents CRUD ---


def create_incident(
    alert_id: int,
    summary: str,
    investigation_notes: str = "",
    analyst_status: str = "Open",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Create an incident record linked to an existing alert."""
    now = _utc_now_str()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO incidents (
                created_at, updated_at, alert_id, summary, investigation_notes, analyst_status
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now, now, int(alert_id), summary, investigation_notes, analyst_status),
        )
        return int(cursor.lastrowid)


def get_incidents(
    analyst_status: str | None = None,
    limit: int = 200,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Retrieve incidents joined with alert metadata."""
    clauses: list[str] = []
    params: list[Any] = []
    if analyst_status:
        clauses.append("i.analyst_status = ?")
        params.append(analyst_status)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT i.*, a.title AS alert_title, a.severity AS alert_severity,
                   a.ip_address AS alert_ip, a.username AS alert_username
            FROM incidents i
            LEFT JOIN alerts a ON i.alert_id = a.id
            {where_sql}
            ORDER BY i.updated_at DESC, i.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(row) for row in rows]


def update_incident(
    incident_id: int,
    analyst_status: str | None = None,
    investigation_notes: str | None = None,
    summary: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    """Update incident fields and refresh updated_at timestamp."""
    updates: list[str] = ["updated_at = ?"]
    params: list[Any] = [_utc_now_str()]

    if analyst_status is not None:
        updates.append("analyst_status = ?")
        params.append(analyst_status)
    if investigation_notes is not None:
        updates.append("investigation_notes = ?")
        params.append(investigation_notes)
    if summary is not None:
        updates.append("summary = ?")
        params.append(summary)

    params.append(int(incident_id))
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            f"UPDATE incidents SET {', '.join(updates)} WHERE id = ?",
            params,
        )
        return cursor.rowcount > 0


# --- Collector Status CRUD ---


def get_collector_status(db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return the singleton collector_status row."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM collector_status WHERE id = 1").fetchone()
        if row is None:
            return {
                "id": 1,
                "is_running": 0,
                "last_poll_time": None,
                "total_collected": 0,
            }
        return dict(row)


def update_collector_status(
    is_running: bool | None = None,
    pid: int | None = None,
    clear_pid: bool = False,
    last_poll_time: str | None = None,
    increment_collected: int = 0,
    total_collected: int | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Update collector_status singleton and return the updated record."""
    current = get_collector_status(db_path=db_path)
    new_running = int(is_running) if is_running is not None else int(current["is_running"])
    if clear_pid:
        new_pid = None
    elif pid is not None:
        new_pid = int(pid)
    else:
        new_pid = current.get("pid")
    new_poll = last_poll_time if last_poll_time is not None else current["last_poll_time"]
    if total_collected is not None:
        new_total = int(total_collected)
    else:
        new_total = int(current["total_collected"]) + int(increment_collected)

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE collector_status
            SET is_running = ?, pid = ?, last_poll_time = ?, total_collected = ?
            WHERE id = 1
            """,
            (new_running, new_pid, new_poll, new_total),
        )
    return get_collector_status(db_path=db_path)


def get_database_summary(db_path: str | Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return table row counts and collector status for UI diagnostics."""
    with get_connection(db_path) as conn:
        events_cnt = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alerts_cnt = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        incidents_cnt = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    return {
        "db_path": str(db_path),
        "events_count": int(events_cnt),
        "alerts_count": int(alerts_cnt),
        "incidents_count": int(incidents_cnt),
        "collector": get_collector_status(db_path=db_path),
    }


# --- Users & Security Audit CRUD ---


def create_user(
    username: str,
    password_hash: str,
    role: str = "Viewer",
    mfa_secret: str | None = None,
    mfa_enabled: bool = False,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Create a new CyberGuard user with a hashed password and validated role."""
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Expected one of {VALID_ROLES}.")
    clean_user = username.strip()
    if not clean_user:
        raise ValueError("Username cannot be empty.")
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, mfa_secret, mfa_enabled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (clean_user, password_hash, role, mfa_secret, int(mfa_enabled), _utc_now_str()),
        )
        return int(cursor.lastrowid)


def get_user_by_username(
    username: str, db_path: str | Path = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    """Fetch user record by exact username."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username.strip(),)
        ).fetchone()
        return dict(row) if row else None


def list_users(db_path: str | Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """List users without exposing password hashes or MFA secrets."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, username, role, mfa_enabled, failed_attempts, locked_until, created_at, last_login
            FROM users
            ORDER BY id ASC
            """
        ).fetchall()
        return [dict(row) for row in rows]


def update_user_login_state(
    username: str,
    failed_attempts: int,
    locked_until: str | None = None,
    last_login: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    """Update failed login counter, lockout timestamp, and last_login."""
    with get_connection(db_path) as conn:
        if last_login is not None:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?, last_login = ?
                WHERE username = ?
                """,
                (int(failed_attempts), locked_until, last_login, username.strip()),
            )
        else:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?
                WHERE username = ?
                """,
                (int(failed_attempts), locked_until, username.strip()),
            )


def update_user_mfa(
    username: str,
    mfa_secret: str | None,
    mfa_enabled: bool,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    """Enable or disable TOTP MFA for a user."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE users SET mfa_secret = ?, mfa_enabled = ? WHERE username = ?",
            (mfa_secret, int(mfa_enabled), username.strip()),
        )
        return cursor.rowcount > 0


def insert_audit_log(
    event_type: str,
    actor: str,
    role: str,
    outcome: str,
    ip_address: str = "127.0.0.1",
    details: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Persist an application security audit event to SQLite."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO security_audit_logs (
                timestamp, event_type, actor, role, outcome, ip_address, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (_utc_now_str(), event_type, actor, role, outcome, ip_address, details[:500]),
        )
        return int(cursor.lastrowid)


def get_audit_logs(
    limit: int = 200,
    event_type: str | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Retrieve application security audit logs ordered newest first."""
    with get_connection(db_path) as conn:
        if event_type:
            rows = conn.execute(
                """
                SELECT * FROM security_audit_logs
                WHERE event_type = ?
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (event_type, int(limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM security_audit_logs
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        return [dict(row) for row in rows]


def check_database_integrity(db_path: str | Path = DEFAULT_DB_PATH) -> bool:
    """Run SQLite PRAGMA integrity_check and return True if 'ok'."""
    with get_connection(db_path) as conn:
        row = conn.execute("PRAGMA integrity_check;").fetchone()
        return bool(row and str(row[0]).lower() == "ok")


def create_secure_backup(
    db_path: str | Path = DEFAULT_DB_PATH,
    backup_dir: str | Path = DEFAULT_BACKUP_DIR,
) -> Path:
    """Create a consistent online SQLite backup with restricted file permissions."""
    src_path = Path(db_path)
    if not src_path.exists():
        raise FileNotFoundError(f"Database file not found: {src_path}")
    if not check_database_integrity(src_path):
        raise RuntimeError("Database integrity check failed prior to backup.")

    dest_dir = Path(backup_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest_path = dest_dir / f"cyberguard_backup_{ts_tag}.db"

    src_conn = sqlite3.connect(str(src_path), timeout=15.0)
    dst_conn = sqlite3.connect(str(dest_path), timeout=15.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    restrict_file_permissions(dest_path)
    return dest_path
