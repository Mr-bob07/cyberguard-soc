"""Unit tests for CyberGuard V3.0 standalone collector.py."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from collector import parse_powershell_events, run_poll_cycle
from utils.database import (
    get_collector_status,
    get_event_count,
    get_events,
    init_db,
    insert_events_deduplicated,
)


def test_parse_powershell_events_extracts_xml_fields() -> None:
    sample_json = json.dumps(
        [
            {
                "TimeCreated": "2026-12-12T12:00:00.0000000+06:00",
                "Id": 4625,
                "ProviderName": "Microsoft-Windows-Security-Auditing",
                "Message": "An account failed to log on.\r\nSubject: ...",
                "Xml": (
                    "<Event><EventData>"
                    "<Data Name='TargetUserName'>admin</Data>"
                    "<Data Name='IpAddress'>185.220.101.45</Data>"
                    "</EventData></Event>"
                ),
            },
            {
                "TimeCreated": "2026-12-12T12:01:00.0000000+06:00",
                "Id": 1102,
                "ProviderName": "Microsoft-Windows-Eventlog",
                "Message": "The audit log was cleared.",
                "Xml": (
                    "<Event><EventData>"
                    "<Data Name='SubjectUserName'>svc_admin</Data>"
                    "</EventData></Event>"
                ),
            },
        ]
    )

    parsed = parse_powershell_events(sample_json)
    assert len(parsed) == 2
    assert parsed[0]["event_id"] == 4625
    assert parsed[0]["event_type"] == "Failed Logon"
    assert parsed[0]["username"] == "admin"
    assert parsed[0]["ip_address"] == "185.220.101.45"

    assert parsed[1]["event_id"] == 1102
    assert parsed[1]["event_type"] == "Audit Log Cleared"
    assert parsed[1]["username"] == "svc_admin"
    assert parsed[1]["ip_address"] == "127.0.0.1"


def test_insert_events_deduplicated_skips_duplicates(tmp_path: Path) -> None:
    db_file = tmp_path / "dedup.db"
    init_db(db_file)

    batch = [
        {
            "timestamp": "2026-12-12 12:00:00",
            "event_id": 4624,
            "event_type": "Successful Logon",
            "username": "alice",
            "ip_address": "10.0.0.5",
            "source": "Security",
        }
    ]
    assert insert_events_deduplicated(batch, db_path=db_file) == 1
    assert insert_events_deduplicated(batch, db_path=db_file) == 0
    assert get_event_count(db_file) == 1


def test_run_poll_cycle_simulate_updates_db_and_status(tmp_path: Path) -> None:
    db_file = tmp_path / "sim.db"
    init_db(db_file)

    inserted = run_poll_cycle(simulate=True, db_path=db_file)
    assert inserted >= 1
    assert get_event_count(db_file) == inserted

    status = get_collector_status(db_file)
    assert status["is_running"] == 1
    assert status["total_collected"] == inserted
    assert status["last_poll_time"] is not None


def test_collector_cli_once_simulate(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_sim.db"
    collector_script = Path(__file__).resolve().parent.parent / "collector.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(collector_script),
            "--simulate",
            "--once",
            "--db-path",
            str(db_file),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert get_event_count(db_file) >= 1
    assert len(get_events(limit=10, db_path=db_file)) >= 1
    # Clean exit resets is_running to 0
    assert get_collector_status(db_file)["is_running"] == 0
