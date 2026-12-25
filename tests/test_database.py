"""Unit tests for CyberGuard V3.0 SQLite database layer."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from utils.database import (
    create_alert,
    create_incident,
    get_alert_by_id,
    get_alerts,
    get_collector_status,
    get_database_summary,
    get_event_count,
    get_events,
    get_incidents,
    init_db,
    insert_event,
    insert_events_bulk,
    update_alert_status,
    update_collector_status,
    update_incident,
)


def test_init_db_creates_tables_indexes_and_collector_row(tmp_path: Path) -> None:
    db_file = tmp_path / "cyberguard_test.db"
    init_db(db_file)
    assert db_file.exists()

    conn = sqlite3.connect(db_file)
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    indexes = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    conn.close()

    assert {"events", "alerts", "incidents", "collector_status"}.issubset(tables)
    assert {"idx_events_timestamp", "idx_alerts_status", "idx_incidents_alert_id"}.issubset(indexes)

    status = get_collector_status(db_file)
    assert status["id"] == 1
    assert status["is_running"] == 0
    assert status["total_collected"] == 0


def test_events_crud(tmp_path: Path) -> None:
    db_file = tmp_path / "events.db"
    init_db(db_file)

    row_id = insert_event(
        timestamp="2026-12-12 10:00:00",
        event_id=4625,
        event_type="Failed Logon",
        username="admin",
        ip_address="192.168.1.45",
        source="Microsoft-Windows-Security-Auditing",
        raw_details="Bad password",
        db_path=db_file,
    )
    assert row_id == 1

    inserted = insert_events_bulk(
        [
            {
                "timestamp": "2026-12-12 10:01:00",
                "event_id": 4624,
                "event_type": "Successful Logon",
                "username": "alice",
                "ip_address": "10.0.0.5",
                "source": "Microsoft-Windows-Security-Auditing",
            },
            {
                "timestamp": "2026-12-12 10:02:00",
                "event_id": 4625,
                "event_type": "Failed Logon",
                "username": "root",
                "ip_address": "192.168.1.45",
                "source": "Microsoft-Windows-Security-Auditing",
            },
        ],
        db_path=db_file,
    )
    assert inserted == 2
    assert get_event_count(db_file) == 3

    failed_events = get_events(event_id=4625, db_path=db_file)
    assert len(failed_events) == 2
    assert failed_events[0]["username"] == "root"


def test_alerts_and_incidents_crud(tmp_path: Path) -> None:
    db_file = tmp_path / "alerts.db"
    init_db(db_file)

    alert_id = create_alert(
        timestamp="2026-12-12 10:05:00",
        title="Suspected Brute Force",
        severity="High",
        username="admin",
        ip_address="185.220.101.45",
        detection_reason="12 failed attempts in 5 minutes",
        db_path=db_file,
    )
    alert = get_alert_by_id(alert_id, db_path=db_file)
    assert alert is not None
    assert alert["status"] == "New"

    assert update_alert_status(alert_id, "Acknowledged", notes="Investigating", db_path=db_file)
    ack_alerts = get_alerts(status="Acknowledged", severity="High", db_path=db_file)
    assert len(ack_alerts) == 1
    assert ack_alerts[0]["notes"] == "Investigating"

    with pytest.raises(ValueError, match="Invalid severity"):
        create_alert(
            timestamp="2026-12-12 10:05:00",
            title="Bad",
            severity="Extreme",
            username="admin",
            ip_address="10.0.0.1",
            detection_reason="test",
            db_path=db_file,
        )

    inc_id = create_incident(
        alert_id=alert_id,
        summary="Brute force from Tor exit node",
        investigation_notes="Blocked at perimeter",
        db_path=db_file,
    )
    assert inc_id == 1
    assert update_incident(inc_id, analyst_status="Closed", db_path=db_file)

    incidents = get_incidents(analyst_status="Closed", db_path=db_file)
    assert len(incidents) == 1
    assert incidents[0]["alert_ip"] == "185.220.101.45"


def test_collector_status_and_summary(tmp_path: Path) -> None:
    db_file = tmp_path / "collector.db"
    init_db(db_file)

    updated = update_collector_status(
        is_running=True,
        last_poll_time="2026-12-12 10:10:00",
        increment_collected=15,
        db_path=db_file,
    )
    assert updated["is_running"] == 1
    assert updated["total_collected"] == 15

    summary = get_database_summary(db_file)
    assert summary["events_count"] == 0
    assert summary["collector"]["is_running"] == 1
