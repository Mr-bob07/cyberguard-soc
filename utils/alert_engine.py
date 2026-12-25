"""Automated threat detection & alert evaluation engine for CyberGuard SOC V3.0."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

import pandas as pd

from utils.analyzer import compute_max_burst_in_window
from utils.database import (
    DEFAULT_DB_PATH,
    create_alert_deduplicated,
    get_events,
    init_db,
)


def _parse_ts(ts_val: Any) -> datetime:
    """Parse timestamp string or pandas Timestamp to datetime."""
    if isinstance(ts_val, pd.Timestamp):
        return ts_val.to_pydatetime()
    if isinstance(ts_val, datetime):
        return ts_val
    return datetime.strptime(str(ts_val)[:19], "%Y-%m-%d %H:%M:%S")


def _is_off_hours(dt: datetime) -> bool:
    """Return True if timestamp falls during off-hours (22:00 - 05:59)."""
    return dt.hour >= 22 or dt.hour < 6


def evaluate_events_batch(
    events: Sequence[dict[str, Any]],
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[int]:
    """Evaluate a batch of normalized events and persist deduplicated alerts to SQLite.

    Returns a list of newly created alert IDs.
    """
    if not events:
        return []

    init_db(db_path)
    created_ids: list[int] = []

    # 1. Per-event critical/high Windows Security Event rules (1102, 4719, 4740)
    for ev in events:
        eid = int(ev.get("event_id", 0))
        ts_str = str(ev.get("timestamp", ""))[:19]
        username = str(ev.get("username", "SYSTEM"))
        ip_addr = str(ev.get("ip_address", "127.0.0.1"))

        if eid == 1102:
            aid = create_alert_deduplicated(
                timestamp=ts_str,
                title="Critical Audit Log Cleared (Event 1102)",
                severity="High",
                username=username,
                ip_address=ip_addr,
                detection_reason=(
                    f"Windows Security Audit Log was cleared (Event ID 1102) by account '{username}'."
                ),
                db_path=db_path,
            )
            if aid is not None:
                created_ids.append(aid)
        elif eid == 4719:
            aid = create_alert_deduplicated(
                timestamp=ts_str,
                title="System Audit Policy Changed (Event 4719)",
                severity="High",
                username=username,
                ip_address=ip_addr,
                detection_reason=(
                    f"System audit policy modification detected (Event ID 4719) by '{username}'."
                ),
                db_path=db_path,
            )
            if aid is not None:
                created_ids.append(aid)
        elif eid == 4740:
            aid = create_alert_deduplicated(
                timestamp=ts_str,
                title="Account Lockout Detected (Event 4740)",
                severity="High",
                username=username,
                ip_address=ip_addr,
                detection_reason=(
                    f"Account '{username}' was locked out (Event ID 4740) from source IP {ip_addr}."
                ),
                db_path=db_path,
            )
            if aid is not None:
                created_ids.append(aid)

    # 2. Aggregate per-IP behavioral rules (4625 bursts, spraying, off-hours)
    by_ip_all: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_ip_failed: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        ip_addr = str(ev.get("ip_address", ""))
        if not ip_addr:
            continue
        by_ip_all[ip_addr].append(ev)
        if int(ev.get("event_id", 0)) == 4625:
            by_ip_failed[ip_addr].append(ev)

    for ip_addr, ip_events in by_ip_all.items():
        failed_events = by_ip_failed.get(ip_addr, [])
        all_timestamps = [_parse_ts(e["timestamp"]) for e in ip_events]
        latest_ts_str = max(all_timestamps).strftime("%Y-%m-%d %H:%M:%S")

        if failed_events:
            failed_ts = [_parse_ts(e["timestamp"]) for e in failed_events]
            latest_fail_str = max(failed_ts).strftime("%Y-%m-%d %H:%M:%S")
            max_burst_10m = compute_max_burst_in_window(failed_ts, window_minutes=10)
            failed_users = sorted({str(e.get("username", "unknown")) for e in failed_events})
            primary_user = failed_users[0] if len(failed_users) == 1 else f"{len(failed_users)} accounts"

            triggered_high_or_med = False

            # High: >= 10 failed logins in 10 minutes
            if max_burst_10m >= 10:
                triggered_high_or_med = True
                aid = create_alert_deduplicated(
                    timestamp=latest_fail_str,
                    title="Suspected High-Velocity Brute Force (10m Burst)",
                    severity="High",
                    username=primary_user,
                    ip_address=ip_addr,
                    detection_reason=(
                        f"IP {ip_addr} recorded {max_burst_10m} failed logins (Event 4625) "
                        f"within a 10-minute window targeting {', '.join(failed_users[:4])}."
                    ),
                    db_path=db_path,
                )
                if aid is not None:
                    created_ids.append(aid)

            # Medium: 5 to 9 failed logins in 10 minutes
            elif 5 <= max_burst_10m <= 9:
                triggered_high_or_med = True
                aid = create_alert_deduplicated(
                    timestamp=latest_fail_str,
                    title="Suspected Failed Login Burst (5-9 in 10m)",
                    severity="Medium",
                    username=primary_user,
                    ip_address=ip_addr,
                    detection_reason=(
                        f"IP {ip_addr} recorded {max_burst_10m} failed logins (Event 4625) "
                        f"within a 10-minute window."
                    ),
                    db_path=db_path,
                )
                if aid is not None:
                    created_ids.append(aid)

            # Medium: Password / Username Spraying (>= 3 distinct usernames)
            if len(failed_users) >= 3:
                triggered_high_or_med = True
                aid = create_alert_deduplicated(
                    timestamp=latest_fail_str,
                    title="Suspected Password Spraying",
                    severity="Medium",
                    username=f"{len(failed_users)} accounts",
                    ip_address=ip_addr,
                    detection_reason=(
                        f"IP {ip_addr} attempted failed logins across {len(failed_users)} "
                        f"distinct usernames ({', '.join(failed_users[:5])})."
                    ),
                    db_path=db_path,
                )
                if aid is not None:
                    created_ids.append(aid)

            # Low: Isolated failed login bursts below Medium threshold (3-4 failed attempts)
            if not triggered_high_or_med and 3 <= len(failed_events) <= 4:
                aid = create_alert_deduplicated(
                    timestamp=latest_fail_str,
                    title="Low-Volume Failed Login Burst",
                    severity="Low",
                    username=primary_user,
                    ip_address=ip_addr,
                    detection_reason=(
                        f"IP {ip_addr} recorded {len(failed_events)} isolated failed login "
                        f"attempts below Medium threshold."
                    ),
                    db_path=db_path,
                )
                if aid is not None:
                    created_ids.append(aid)

        # Low: Repeated off-hours login attempts (>= 2 attempts between 22:00 and 05:59)
        off_hours_events = [e for e in ip_events if _is_off_hours(_parse_ts(e["timestamp"]))]
        if len(off_hours_events) >= 2:
            off_users = sorted({str(e.get("username", "unknown")) for e in off_hours_events})
            off_ts = max(_parse_ts(e["timestamp"]) for e in off_hours_events).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            aid = create_alert_deduplicated(
                timestamp=off_ts,
                title="Repeated Off-Hours Login Activity",
                severity="Low",
                username=off_users[0] if len(off_users) == 1 else f"{len(off_users)} accounts",
                ip_address=ip_addr,
                detection_reason=(
                    f"IP {ip_addr} generated {len(off_hours_events)} login attempts during "
                    f"off-hours (22:00-05:59) for {', '.join(off_users[:4])}."
                ),
                db_path=db_path,
            )
            if aid is not None:
                created_ids.append(aid)

    return created_ids


def evaluate_sqlite_events(
    db_path: str | Path = DEFAULT_DB_PATH,
    lookback_limit: int = 500,
) -> list[int]:
    """Read recent events from SQLite and evaluate Phase 5 alert rules."""
    events = get_events(limit=lookback_limit, db_path=db_path)
    return evaluate_events_batch(events, db_path=db_path)


def evaluate_csv_dataframe(
    df: pd.DataFrame,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[int]:
    """Convert a validated CSV login DataFrame to event dicts and evaluate alerts."""
    if df is None or df.empty:
        return []
    records: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        status_str = str(row["status"]).strip().upper()
        eid = 4624 if status_str == "SUCCESS" else 4625
        ts_val = pd.Timestamp(row["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        records.append(
            {
                "timestamp": ts_val,
                "event_id": eid,
                "event_type": "Successful Logon" if eid == 4624 else "Failed Logon",
                "username": str(row["username"]),
                "ip_address": str(row["ip_address"]),
                "source": "CSV-Import",
            }
        )
    return evaluate_events_batch(records, db_path=db_path)
