"""Unit tests for CyberGuard V3.0 Phase 5 automated alert engine."""

from __future__ import annotations

from pathlib import Path

from utils.alert_engine import (
    evaluate_csv_dataframe,
    evaluate_events_batch,
    evaluate_sqlite_events,
)
from utils.database import (
    get_alert_summary_counts,
    get_alerts,
    init_db,
    insert_events_bulk,
    update_alert_status,
)
from utils.sample_data import generate_sample_logs


def test_high_severity_critical_event_ids_and_dedup(tmp_path: Path) -> None:
    db_file = tmp_path / "high_events.db"
    init_db(db_file)

    events = [
        {
            "timestamp": "2026-12-12 10:00:00",
            "event_id": 1102,
            "event_type": "Audit Log Cleared",
            "username": "admin",
            "ip_address": "127.0.0.1",
            "source": "Security",
        },
        {
            "timestamp": "2026-12-12 10:01:00",
            "event_id": 4719,
            "event_type": "System Audit Policy Changed",
            "username": "SYSTEM",
            "ip_address": "127.0.0.1",
            "source": "Security",
        },
        {
            "timestamp": "2026-12-12 10:02:00",
            "event_id": 4740,
            "event_type": "Account Lockout",
            "username": "svc_deploy",
            "ip_address": "192.168.1.45",
            "source": "Security",
        },
    ]

    created_first = evaluate_events_batch(events, db_path=db_file)
    assert len(created_first) == 3

    # Re-evaluating the same window should create 0 duplicate alerts
    created_second = evaluate_events_batch(events, db_path=db_file)
    assert created_second == []

    summary = get_alert_summary_counts(db_path=db_file)
    assert summary["High"] == 3
    assert summary["New"] == 3


def test_high_and_medium_burst_and_spraying_rules(tmp_path: Path) -> None:
    db_file = tmp_path / "bursts.db"
    init_db(db_file)

    # 10 failed logins in 10 minutes -> High
    high_burst = [
        {
            "timestamp": f"2026-12-12 14:0{i}:00",
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": "admin",
            "ip_address": "185.220.101.45",
            "source": "Security",
        }
        for i in range(10)
    ]
    # 6 failed logins across 3 users in 10 minutes -> Medium (5-9 burst) + Medium (Spraying)
    med_spray = [
        {
            "timestamp": f"2026-12-12 14:1{i}:00",
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": f"user_{i % 3}",
            "ip_address": "45.155.205.91",
            "source": "Security",
        }
        for i in range(6)
    ]

    insert_events_bulk(high_burst + med_spray, db_path=db_file)
    created = evaluate_sqlite_events(db_path=db_file)
    assert len(created) == 3

    alerts = get_alerts(db_path=db_file)
    titles = {a["title"] for a in alerts}
    assert "Suspected High-Velocity Brute Force (10m Burst)" in titles
    assert "Suspected Failed Login Burst (5-9 in 10m)" in titles
    assert "Suspected Password Spraying" in titles


def test_low_severity_off_hours_and_isolated_burst(tmp_path: Path) -> None:
    db_file = tmp_path / "low_rules.db"
    init_db(db_file)

    events = [
        # 3 isolated failed logins at 15:00 (below Medium 5-9)
        {
            "timestamp": "2026-12-12 15:00:00",
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": "alice",
            "ip_address": "203.0.113.10",
            "source": "Security",
        },
        {
            "timestamp": "2026-12-12 15:02:00",
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": "alice",
            "ip_address": "203.0.113.10",
            "source": "Security",
        },
        {
            "timestamp": "2026-12-12 15:04:00",
            "event_id": 4625,
            "event_type": "Failed Logon",
            "username": "alice",
            "ip_address": "203.0.113.10",
            "source": "Security",
        },
        # 2 off-hours logins at 02:15 and 02:20
        {
            "timestamp": "2026-12-12 02:15:00",
            "event_id": 4624,
            "event_type": "Successful Logon",
            "username": "bob",
            "ip_address": "10.20.4.15",
            "source": "Security",
        },
        {
            "timestamp": "2026-12-12 02:20:00",
            "event_id": 4624,
            "event_type": "Successful Logon",
            "username": "bob",
            "ip_address": "10.20.4.15",
            "source": "Security",
        },
    ]

    created = evaluate_events_batch(events, db_path=db_file)
    assert len(created) == 2
    summary = get_alert_summary_counts(db_path=db_file)
    assert summary["Low"] == 2

    # Triage one alert
    assert update_alert_status(created[0], "False Positive", notes="Expected night batch", db_path=db_file)
    assert get_alert_summary_counts(db_path=db_file)["New"] == 1


def test_evaluate_csv_dataframe_generates_alerts(tmp_path: Path) -> None:
    db_file = tmp_path / "csv_alerts.db"
    init_db(db_file)

    sample_df = generate_sample_logs(seed=42)
    created = evaluate_csv_dataframe(sample_df, db_path=db_file)
    assert len(created) >= 3
    summary = get_alert_summary_counts(db_path=db_file)
    assert summary["total"] == len(created)
