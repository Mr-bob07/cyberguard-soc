"""V3.0 integration tests for SQLite CRUD, alert severity rules, triage, and PDF/CSV reports."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from utils.alert_engine import evaluate_events_batch
from utils.database import (
    create_incident,
    get_alert_by_id,
    get_alerts,
    get_incidents,
    init_db,
    insert_events_bulk,
    update_alert_status,
    update_incident,
)
from utils.report_generator import (
    REPORT_SCOPES,
    build_scoped_report_data,
    export_report_csv_bytes,
    export_report_pdf_bytes,
)


def test_v3_sqlite_crud_and_false_positive_triage(tmp_path: Path) -> None:
    db_file = tmp_path / "v3_crud.db"
    init_db(db_file)

    now_str = "2026-12-12 14:00:00"
    events = [
        {
            "timestamp": now_str,
            "event_id": 4624,
            "event_type": "Successful Logon",
            "username": "alice",
            "ip_address": "10.0.0.10",
            "source": "Security",
        },
        {
            "timestamp": now_str,
            "event_id": 4740,
            "event_type": "Account Lockout",
            "username": "bob",
            "ip_address": "192.168.1.50",
            "source": "Security",
        },
        {
            "timestamp": now_str,
            "event_id": 1102,
            "event_type": "Audit Log Cleared",
            "username": "admin",
            "ip_address": "127.0.0.1",
            "source": "Security",
        },
        {
            "timestamp": now_str,
            "event_id": 4719,
            "event_type": "System Audit Policy Changed",
            "username": "SYSTEM",
            "ip_address": "127.0.0.1",
            "source": "Security",
        },
    ]
    assert insert_events_bulk(events, db_path=db_file) == 4

    created_ids = evaluate_events_batch(events, db_path=db_file)
    assert len(created_ids) == 3  # 4740, 1102, 4719 -> all High

    alerts = get_alerts(severity="High", db_path=db_file)
    assert len(alerts) == 3

    target_alert_id = alerts[0]["id"]
    assert update_alert_status(
        target_alert_id,
        "False Positive",
        notes="Verified maintenance window",
        db_path=db_file,
    )
    updated = get_alert_by_id(target_alert_id, db_path=db_file)
    assert updated is not None
    assert updated["status"] == "False Positive"
    assert updated["notes"] == "Verified maintenance window"

    inc_id = create_incident(
        alert_id=target_alert_id,
        summary="Maintenance audit check",
        investigation_notes="Confirmed with IT ops",
        analyst_status="Closed",
        db_path=db_file,
    )
    assert update_incident(inc_id, investigation_notes="Closed after verification", db_path=db_file)
    incidents = get_incidents(analyst_status="Closed", db_path=db_file)
    assert len(incidents) == 1
    assert incidents[0]["investigation_notes"] == "Closed after verification"


def test_v3_scoped_csv_and_pdf_report_generation(tmp_path: Path) -> None:
    db_file = tmp_path / "v3_reports.db"
    init_db(db_file)

    now = datetime.now()
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    events = [
        {
            "timestamp": now_str,
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": f"user_{i}",
            "ip_address": "185.220.101.45",
            "source": "Security",
        }
        for i in range(6)
    ]
    insert_events_bulk(events, db_path=db_file)
    evaluate_events_batch(events, db_path=db_file)

    for scope in REPORT_SCOPES:
        report_data = build_scoped_report_data(scope=scope, db_path=db_file, now=now)
        csv_bytes = export_report_csv_bytes(report_data)
        pdf_bytes = export_report_pdf_bytes(report_data)

        assert len(csv_bytes) > 0
        assert pdf_bytes.startswith(b"%PDF")
