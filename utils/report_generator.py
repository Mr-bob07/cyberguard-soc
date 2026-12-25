"""Scoped SOC report builder with CSV and PDF (fpdf2) exports for CyberGuard V3.0."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.enums import XPos, YPos
import pandas as pd

from utils.database import DEFAULT_DB_PATH, get_alerts, get_events

REPORT_SCOPES: tuple[str, ...] = (
    "Daily Report (Last 24h)",
    "Weekly Report (Last 7d)",
    "Failed Login Report",
    "Suspicious Activity & Alert Report",
)


def _safe_latin1(text: Any) -> str:
    """Sanitize text for standard PDF core fonts."""
    return str(text).encode("latin-1", "replace").decode("latin-1")


def _events_to_df(events: list[dict[str, Any]], csv_df: pd.DataFrame | None) -> pd.DataFrame:
    """Combine SQLite events with optional in-session CSV logs into a unified DataFrame."""
    rows: list[dict[str, Any]] = []
    for ev in events:
        rows.append(
            {
                "timestamp": str(ev.get("timestamp", ""))[:19],
                "event_id": int(ev.get("event_id", 0)),
                "event_type": str(ev.get("event_type", "")),
                "username": str(ev.get("username", "")),
                "ip_address": str(ev.get("ip_address", "")),
                "source": str(ev.get("source", "")),
                "details": str(ev.get("raw_details", "")),
            }
        )

    if csv_df is not None and not csv_df.empty:
        for _, r in csv_df.iterrows():
            status_val = str(r["status"]).strip().upper()
            eid = 4624 if status_val == "SUCCESS" else 4625
            rows.append(
                {
                    "timestamp": pd.Timestamp(r["timestamp"]).strftime("%Y-%m-%d %H:%M:%S"),
                    "event_id": eid,
                    "event_type": "Successful Logon" if eid == 4624 else "Failed Logon",
                    "username": str(r["username"]),
                    "ip_address": str(r["ip_address"]),
                    "source": "CSV-Session",
                    "details": f"CSV status={status_val}",
                }
            )

    if not rows:
        return pd.DataFrame(
            columns=["timestamp", "event_id", "event_type", "username", "ip_address", "source", "details"]
        )

    df = pd.DataFrame(rows)
    df["_ts_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.sort_values("_ts_dt", ascending=False).reset_index(drop=True)
    return df


def build_scoped_report_data(
    scope: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    csv_df: pd.DataFrame | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Assemble filtered events, alerts, KPIs, and severity breakdowns for a report scope."""
    ref_now = now or datetime.now()
    raw_events = get_events(limit=1000, db_path=db_path)
    raw_alerts = get_alerts(limit=500, db_path=db_path)

    events_df = _events_to_df(raw_events, csv_df)
    alerts_df = (
        pd.DataFrame(raw_alerts)
        if raw_alerts
        else pd.DataFrame(
            columns=["id", "timestamp", "title", "severity", "status", "username", "ip_address", "detection_reason", "notes"]
        )
    )

    if scope == "Daily Report (Last 24h)":
        cutoff = ref_now - timedelta(hours=24)
        if not events_df.empty:
            events_df = events_df[events_df["_ts_dt"] >= cutoff].reset_index(drop=True)
        if not alerts_df.empty:
            a_dt = pd.to_datetime(alerts_df["timestamp"], errors="coerce")
            alerts_df = alerts_df[a_dt >= cutoff].reset_index(drop=True)
    elif scope == "Weekly Report (Last 7d)":
        cutoff = ref_now - timedelta(days=7)
        if not events_df.empty:
            events_df = events_df[events_df["_ts_dt"] >= cutoff].reset_index(drop=True)
        if not alerts_df.empty:
            a_dt = pd.to_datetime(alerts_df["timestamp"], errors="coerce")
            alerts_df = alerts_df[a_dt >= cutoff].reset_index(drop=True)
    elif scope == "Failed Login Report":
        if not events_df.empty:
            events_df = events_df[events_df["event_id"] == 4625].reset_index(drop=True)
    elif scope == "Suspicious Activity & Alert Report":
        if not events_df.empty:
            events_df = events_df[
                events_df["event_id"].isin([4625, 4740, 1102, 4719])
            ].reset_index(drop=True)

    if "_ts_dt" in events_df.columns:
        events_df = events_df.drop(columns=["_ts_dt"])

    total_events = len(events_df)
    failed_events = int((events_df["event_id"] == 4625).sum()) if not events_df.empty else 0
    success_events = int((events_df["event_id"] == 4624).sum()) if not events_df.empty else 0

    sev_counts = {"High": 0, "Medium": 0, "Low": 0}
    if not alerts_df.empty:
        vc = alerts_df["severity"].value_counts().to_dict()
        for sev in ("High", "Medium", "Low"):
            sev_counts[sev] = int(vc.get(sev, 0))

    return {
        "scope": scope,
        "generated_at": ref_now.strftime("%Y-%m-%d %H:%M:%S"),
        "kpis": {
            "total_events": total_events,
            "successful_logins": success_events,
            "failed_logins": failed_events,
            "total_alerts": len(alerts_df),
        },
        "severity_counts": sev_counts,
        "events_df": events_df,
        "alerts_df": alerts_df,
    }


def export_report_csv_bytes(report_data: dict[str, Any]) -> bytes:
    """Export the primary scoped table as UTF-8 CSV bytes."""
    scope = report_data["scope"]
    if scope == "Suspicious Activity & Alert Report" and not report_data["alerts_df"].empty:
        return report_data["alerts_df"].to_csv(index=False).encode("utf-8")
    return report_data["events_df"].to_csv(index=False).encode("utf-8")


def export_report_pdf_bytes(report_data: dict[str, Any]) -> bytes:
    """Generate a formatted executive SOC PDF report using fpdf2."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()

    # Executive Header Banner
    pdf.set_fill_color(10, 14, 23)
    pdf.rect(0, 0, 210, 32, style="F")
    pdf.set_text_color(249, 250, 251)
    pdf.set_font("Helvetica", style="B", size=16)
    pdf.set_y(8)
    pdf.cell(
        0,
        8,
        _safe_latin1("CyberGuard SOC V3.0 - Security Report"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", size=10)
    pdf.set_text_color(156, 163, 175)
    pdf.cell(
        0,
        6,
        _safe_latin1(
            f"Scope: {report_data['scope']}  |  Generated: {report_data['generated_at']}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.ln(10)
    pdf.set_text_color(17, 24, 39)

    # KPI Summary
    kpis = report_data["kpis"]
    sev = report_data["severity_counts"]
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(0, 8, "1. Executive Summary KPIs", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", size=10)
    half_w = pdf.epw / 2.0
    pdf.cell(half_w, 7, f"Total Events in Scope: {kpis['total_events']:,}", border=1)
    pdf.cell(
        half_w,
        7,
        f"Total Alerts in Scope: {kpis['total_alerts']:,}",
        border=1,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.cell(half_w, 7, f"Successful Logins (4624): {kpis['successful_logins']:,}", border=1)
    pdf.cell(
        half_w,
        7,
        f"Failed Logins (4625): {kpis['failed_logins']:,}",
        border=1,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.ln(4)
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(0, 8, "2. Alert Severity Breakdown", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", size=10)
    third_w = pdf.epw / 3.0
    pdf.cell(third_w, 7, f"High: {sev['High']:,}", border=1)
    pdf.cell(third_w, 7, f"Medium: {sev['Medium']:,}", border=1)
    pdf.cell(
        third_w,
        7,
        f"Low: {sev['Low']:,}",
        border=1,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    # Alerts Section
    alerts_df: pd.DataFrame = report_data["alerts_df"]
    pdf.ln(5)
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(
        0,
        8,
        f"3. Flagged Alerts (Top {min(20, len(alerts_df))})",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", size=9)
    if alerts_df.empty:
        pdf.cell(
            0,
            6,
            "No alerts recorded for this report scope.",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for _, row in alerts_df.head(20).iterrows():
            line = (
                f"[{row['severity']}] [{row['status']}] {row['timestamp']} | "
                f"IP: {row['ip_address']} | User: {row['username']} | {row['title']}"
            )
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5,
                _safe_latin1(line),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )

    # Events Section
    events_df: pd.DataFrame = report_data["events_df"]
    pdf.ln(4)
    pdf.set_font("Helvetica", style="B", size=12)
    pdf.cell(
        0,
        8,
        f"4. Event Log Sample (Top {min(25, len(events_df))})",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", size=8)
    if events_df.empty:
        pdf.cell(
            0,
            6,
            "No events recorded for this report scope.",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for _, row in events_df.head(25).iterrows():
            line = (
                f"{row['timestamp']} | ID {row['event_id']} ({row['event_type']}) | "
                f"User: {row['username']} | IP: {row['ip_address']}"
            )
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5,
                _safe_latin1(line),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )

    output = pdf.output()
    if isinstance(output, (bytes, bytearray)):
        return bytes(output)
    return str(output).encode("latin-1")
