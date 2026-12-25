"""Standalone Windows Security Event Log collector for CyberGuard SOC V3.0."""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import sys
import time
from typing import Any
import xml.etree.ElementTree as ET

from utils.alert_engine import evaluate_sqlite_events
from utils.database import (
    DEFAULT_DB_PATH,
    init_db,
    insert_events_deduplicated,
    update_collector_status,
)

TARGET_EVENT_IDS: tuple[int, ...] = (4624, 4625, 4740, 1102, 4719)

EVENT_TYPE_MAP: dict[int, str] = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4740: "Account Lockout",
    1102: "Audit Log Cleared",
    4719: "System Audit Policy Changed",
}

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: Any) -> None:
    """Handle SIGINT/SIGTERM for graceful shutdown."""
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _parse_event_xml(xml_str: str) -> dict[str, str]:
    """Extract TargetUserName, SubjectUserName, and IpAddress from Windows Event XML."""
    extracted: dict[str, str] = {}
    if not xml_str:
        return extracted
    try:
        root = ET.fromstring(xml_str)
        for data_el in root.iter():
            if data_el.tag.endswith("Data"):
                name = data_el.attrib.get("Name", "")
                if name and data_el.text:
                    extracted[name] = data_el.text.strip()
    except ET.ParseError:
        pass
    return extracted


def _normalize_timestamp(raw_ts: Any) -> str:
    """Convert PowerShell TimeCreated string/ISO timestamp to YYYY-MM-DD HH:MM:SS."""
    if not raw_ts:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    text = str(raw_ts).strip()
    # Handle /Date(1734000000000)/ format emitted by older PowerShell ConvertTo-Json
    if text.startswith("/Date(") and text.endswith(")/"):
        ms_part = text[6:-2].split("+")[0].split("-")[0]
        dt = datetime.fromtimestamp(int(ms_part) / 1000.0)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_powershell_events(raw_json: str) -> list[dict[str, Any]]:
    """Parse JSON output from PowerShell Get-WinEvent into normalized event dicts."""
    if not raw_json or not raw_json.strip():
        return []

    payload = json.loads(raw_json)
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list):
        return []

    parsed: list[dict[str, Any]] = []
    for item in payload:
        event_id = int(item.get("Id", 0))
        if event_id not in EVENT_TYPE_MAP:
            continue

        xml_fields = _parse_event_xml(str(item.get("Xml", "")))
        username = (
            xml_fields.get("TargetUserName")
            or xml_fields.get("SubjectUserName")
            or "SYSTEM"
        )
        raw_ip = xml_fields.get("IpAddress", "").strip()
        ip_address = "127.0.0.1" if raw_ip in ("", "-", "::1") else raw_ip
        message = str(item.get("Message", "")).strip().splitlines()[0] if item.get("Message") else ""

        parsed.append(
            {
                "timestamp": _normalize_timestamp(item.get("TimeCreated")),
                "event_id": event_id,
                "event_type": EVENT_TYPE_MAP[event_id],
                "username": username,
                "ip_address": ip_address,
                "source": str(item.get("ProviderName") or "Microsoft-Windows-Security-Auditing"),
                "raw_details": message[:400],
            }
        )
    return parsed


def fetch_windows_security_events(max_events: int = 40) -> tuple[list[dict[str, Any]], bool]:
    """Run PowerShell Get-WinEvent for target Security Event IDs.

    Returns (events_list, used_fallback_flag).
    If Security log access is denied (non-Administrator), returns ([], True).
    """
    ids_csv = ",".join(str(eid) for eid in TARGET_EVENT_IDS)
    ps_script = (
        f"$events = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id={ids_csv}}} "
        f"-MaxEvents {int(max_events)} -ErrorAction Stop | "
        "Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToString('o')}}, "
        "Id, ProviderName, Message, @{Name='Xml';Expression={$_.ToXml()}}; "
        "$events | ConvertTo-Json -Depth 3 -Compress"
    )

    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return [], True

    if proc.returncode != 0:
        stderr_lower = (proc.stderr or "").lower()
        # No matching events found is not a permission error
        if "no events were found" in stderr_lower:
            return [], False
        return [], True

    try:
        return parse_powershell_events(proc.stdout), False
    except json.JSONDecodeError:
        return [], True


def generate_simulated_events(count: int = 3) -> list[dict[str, Any]]:
    """Generate realistic simulated Windows Security events for non-admin testing."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    profiles = [
        (4624, "alice.chen", "10.20.4.15", "An account was successfully logged on (Simulated)."),
        (4624, "bob.martinez", "10.20.4.22", "An account was successfully logged on (Simulated)."),
        (4625, "admin", "185.220.101.45", "An account failed to log on: Unknown user name or bad password (Simulated)."),
        (4625, "root", "45.155.205.91", "An account failed to log on: Bad password (Simulated)."),
        (4740, "svc_deploy", "192.168.1.45", "A user account was locked out after repeated failures (Simulated)."),
        (4719, "SYSTEM", "127.0.0.1", "System audit policy was changed (Simulated)."),
        (1102, "admin", "127.0.0.1", "The audit log was cleared (Simulated critical tamper event)."),
    ]
    weights = [35, 25, 20, 10, 5, 3, 2]
    chosen = random.choices(profiles, weights=weights, k=count)
    return [
        {
            "timestamp": now_str,
            "event_id": eid,
            "event_type": EVENT_TYPE_MAP[eid],
            "username": user,
            "ip_address": ip,
            "source": "CyberGuard-Simulator",
            "raw_details": details,
        }
        for eid, user, ip, details in chosen
    ]


def run_poll_cycle(
    simulate: bool = False,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Execute one collection cycle, insert new events, and update collector_status."""
    if simulate:
        events = generate_simulated_events(count=3)
    else:
        events, needs_fallback = fetch_windows_security_events()
        if needs_fallback:
            events = generate_simulated_events(count=2)

    inserted = insert_events_deduplicated(events, db_path=db_path)
    if inserted > 0:
        evaluate_sqlite_events(db_path=db_path)
    poll_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    update_collector_status(
        is_running=True,
        pid=os.getpid(),
        last_poll_time=poll_time,
        increment_collected=inserted,
        db_path=db_path,
    )
    return inserted


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberGuard Windows Security Event Log Collector")
    parser.add_argument("--simulate", action="store_true", help="Force simulated Windows Security events")
    parser.add_argument("--interval", type=int, default=5, help="Polling interval in seconds (default: 5)")
    parser.add_argument("--once", action="store_true", help="Run a single polling cycle and exit")
    parser.add_argument("--db-path", type=str, default=str(DEFAULT_DB_PATH), help="Path to SQLite database")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    db_path = Path(args.db_path)
    init_db(db_path)
    update_collector_status(is_running=True, pid=os.getpid(), db_path=db_path)

    try:
        while not _STOP_REQUESTED:
            run_poll_cycle(simulate=args.simulate, db_path=db_path)
            if args.once:
                break
            for _ in range(max(1, args.interval)):
                if _STOP_REQUESTED:
                    break
                time.sleep(1)
    finally:
        update_collector_status(is_running=False, clear_pid=True, db_path=db_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
