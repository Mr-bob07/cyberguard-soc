"""CyberGuard - Security Operations Center (SOC) Login Log Analyzer v3.0."""

from __future__ import annotations

import ctypes
import html
from pathlib import Path
import subprocess
import sys
import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from utils.alert_engine import evaluate_csv_dataframe, evaluate_sqlite_events
from utils.analyzer import (
    LogValidationError,
    analyze_logs,
    compute_username_analysis,
    filter_logs_by_timerange,
    generate_executive_report,
    load_and_validate_csv,
    validate_and_clean_logs,
)
from utils.audit_logger import log_security_event
from utils.auth import (
    DEFAULT_SESSION_TIMEOUT_MINUTES,
    authenticate_user,
    ensure_default_users,
    generate_mfa_secret,
    get_totp_uri,
    has_permission,
    hash_password,
    is_session_expired,
    verify_totp_code,
)
from utils.database import (
    create_incident,
    create_secure_backup,
    create_user,
    get_alert_summary_counts,
    get_alerts,
    get_audit_logs,
    get_collector_status,
    get_database_summary,
    get_event_counts_by_id,
    get_events,
    get_incidents,
    get_user_by_username,
    init_db,
    list_users,
    update_alert_status,
    update_collector_status,
    update_incident,
    update_user_mfa,
)
from utils.report_generator import (
    REPORT_SCOPES,
    build_scoped_report_data,
    export_report_csv_bytes,
    export_report_pdf_bytes,
)
from utils.sample_data import generate_sample_logs, generate_sample_logs_csv
from utils.security_health import get_security_health_checks

st.set_page_config(
    page_title="CyberGuard SOC | Login Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PAGES = [
    "Overview",
    "Log Analyzer",
    "Suspicious IPs",
    "Analytics",
    "Live Monitor",
    "Alert Center",
    "Windows Events",
    "Incident History",
    "Reports",
    "Security Center",
    "Settings",
    "About",
]


def inject_soc_theme() -> None:
    """Apply custom dark-mode SOC CSS styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #0A0E17;
            color: #F3F4F6;
        }
        [data-testid="stSidebar"] {
            background-color: #0D1320;
            border-right: 1px solid #1F2937;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label {
            width: 100%;
            padding: 0.35rem 0.65rem;
            border-radius: 8px;
            margin-bottom: 0.15rem;
            transition: background-color 0.15s ease;
            cursor: pointer;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label:hover {
            background-color: rgba(16, 185, 129, 0.10);
        }
        .soc-header {
            padding: 1.15rem 1.4rem;
            background: linear-gradient(135deg, #111827 0%, #0F172A 100%);
            border: 1px solid #1F2937;
            border-radius: 12px;
            margin-bottom: 1.25rem;
        }
        .soc-title {
            font-size: 1.65rem;
            font-weight: 700;
            color: #F9FAFB;
            margin: 0;
            letter-spacing: 0.02em;
        }
        .soc-subtitle {
            font-size: 0.92rem;
            color: #9CA3AF;
            margin-top: 0.3rem;
        }
        .kpi-card {
            background-color: #111827;
            border: 1px solid #1F2937;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
            height: 100%;
        }
        .kpi-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #9CA3AF;
            margin-bottom: 0.4rem;
        }
        .kpi-value {
            font-size: 1.85rem;
            font-weight: 700;
            color: #F9FAFB;
            line-height: 1.2;
        }
        .kpi-value-green {
            color: #10B981;
        }
        .kpi-value-red {
            color: #EF4444;
        }
        .kpi-value-amber {
            color: #F59E0B;
        }
        .kpi-value-blue {
            color: #3B82F6;
        }
        .kpi-sub {
            font-size: 0.78rem;
            color: #6B7280;
            margin-top: 0.35rem;
        }
        .soc-card {
            background-color: #111827;
            border: 1px solid #1F2937;
            border-radius: 12px;
            padding: 1.15rem 1.3rem;
            margin-bottom: 1rem;
        }
        .alert-banner-danger {
            background-color: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-left: 4px solid #EF4444;
            border-radius: 10px;
            padding: 0.95rem 1.15rem;
            color: #FEE2E2;
            margin-bottom: 1.25rem;
        }
        .alert-banner-safe {
            background-color: rgba(16, 185, 129, 0.10);
            border: 1px solid rgba(16, 185, 129, 0.40);
            border-left: 4px solid #10B981;
            border-radius: 10px;
            padding: 0.95rem 1.15rem;
            color: #D1FAE5;
            margin-bottom: 1.25rem;
        }
        .risk-badge-high {
            background-color: rgba(239, 68, 68, 0.20);
            color: #FCA5A5;
            border: 1px solid #EF4444;
            padding: 0.15rem 0.6rem;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .risk-badge-medium {
            background-color: rgba(245, 158, 11, 0.18);
            color: #FCD34D;
            border: 1px solid #F59E0B;
            padding: 0.15rem 0.6rem;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .risk-badge-low {
            background-color: rgba(59, 130, 246, 0.18);
            color: #93C5FD;
            border: 1px solid #3B82F6;
            padding: 0.15rem 0.6rem;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_session_state() -> None:
    """Initialize persistent session state keys and ensure SQLite DB & default users exist."""
    init_db()
    ensure_default_users()
    defaults = {
        "auth_user": None,
        "last_activity_ts": None,
        "session_timeout_minutes": DEFAULT_SESSION_TIMEOUT_MINUTES,
        "pending_mfa_secret": None,
        "logs_df": None,
        "data_source_name": None,
        "last_uploaded_file_id": None,
        "failed_threshold": 5,
        "burst_threshold": 5,
        "spray_user_threshold": 3,
        "analysis_results": None,
        "analysis_history": [],
        "active_page": "Overview",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _current_actor() -> tuple[str, str]:
    """Return (username, role) of the authenticated user."""
    user = st.session_state.get("auth_user") or {}
    return str(user.get("username", "anonymous")), str(user.get("role", "Viewer"))


def render_login_gate() -> None:
    """Render the CyberGuard SOC authentication gate."""
    render_header(
        "🔐 CyberGuard SOC — Secure Sign In",
        "Authentication is required to access security telemetry, logs, and controls.",
    )
    _, col_center, _ = st.columns([1, 1.4, 1])
    with col_center:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        with st.form("cyberguard_login_form"):
            username = st.text_input("Username", placeholder="e.g., admin or viewer")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            mfa_code = st.text_input(
                "6-Digit MFA Code (if enabled)",
                placeholder="Optional unless MFA is enabled",
                max_chars=6,
            )
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
            if submitted:
                ok, user_obj, msg = authenticate_user(
                    username=username,
                    password=password,
                    mfa_code=mfa_code,
                )
                if ok and user_obj is not None:
                    st.session_state["auth_user"] = user_obj
                    st.session_state["last_activity_ts"] = time.time()
                    st.rerun()
                else:
                    st.error(msg)
        st.markdown("</div>", unsafe_allow_html=True)
        with st.expander("Initial Demo Accounts (Change in Security Center)"):
            st.caption(
                "• **Admin:** `admin` / `CyberGuard!Admin2026` (full control)\n"
                "• **Viewer:** `viewer` / `CyberGuard!Viewer2026` (read-only)\n\n"
                "Override defaults via `CYBERGUARD_ADMIN_PASSWORD` / `CYBERGUARD_VIEWER_PASSWORD`."
            )


def record_history_snapshot(
    df: pd.DataFrame, results: dict, source_name: str
) -> None:
    """Append an analysis snapshot to session_state.analysis_history."""
    history: list[dict] = st.session_state.get("analysis_history", [])
    suspicious_df = results["suspicious_ips"]
    high_cnt = (
        int((suspicious_df["risk_level"] == "High").sum())
        if not suspicious_df.empty
        else 0
    )
    snapshot = {
        "run_id": len(history) + 1,
        "analyzed_at": results["analyzed_at"],
        "source_name": source_name,
        "threshold": results["threshold"],
        "burst_threshold": results["burst_threshold"],
        "spray_user_threshold": results["spray_user_threshold"],
        "total_attempts": results["kpis"]["total_attempts"],
        "failed_logins": results["kpis"]["failed_logins"],
        "suspicious_count": len(suspicious_df),
        "high_risk_count": high_cnt,
        "df": df.copy(),
        "results": results,
    }
    history.append(snapshot)
    st.session_state["analysis_history"] = history[-15:]


def refresh_analysis(record_history: bool = True) -> None:
    """Recompute analysis results whenever logs or thresholds change."""
    df = st.session_state.get("logs_df")
    if df is not None and not df.empty:
        results = analyze_logs(
            df,
            threshold=int(st.session_state["failed_threshold"]),
            burst_threshold=int(st.session_state["burst_threshold"]),
            burst_window_minutes=10,
            spray_user_threshold=int(st.session_state["spray_user_threshold"]),
        )
        st.session_state["analysis_results"] = results
        if record_history:
            source_name = st.session_state.get("data_source_name") or "Loaded CSV"
            record_history_snapshot(df, results, source_name)
    else:
        st.session_state["analysis_results"] = None


def run_filtered_analysis(df: pd.DataFrame) -> dict:
    """Run analysis on a date-filtered DataFrame using current thresholds."""
    return analyze_logs(
        df,
        threshold=int(st.session_state["failed_threshold"]),
        burst_threshold=int(st.session_state["burst_threshold"]),
        burst_window_minutes=10,
        spray_user_threshold=int(st.session_state["spray_user_threshold"]),
    )


def render_header(title: str, subtitle: str) -> None:
    """Render a consistent SOC page header."""
    st.markdown(
        f"""
        <div class="soc-header">
            <div class="soc-title">{html.escape(title)}</div>
            <div class="soc-subtitle">{html.escape(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str, value: str, subtext: str = "", variant: str = "default"
) -> None:
    """Render a dark-slate KPI metric card."""
    color_class = {
        "green": "kpi-value-green",
        "red": "kpi-value-red",
        "amber": "kpi-value-amber",
        "blue": "kpi-value-blue",
    }.get(variant, "")
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-label">{html.escape(label)}</div>
            <div class="kpi-value {color_class}">{html.escape(value)}</div>
            <div class="kpi-sub">{html.escape(subtext)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_no_data_notice() -> None:
    """Show a clean prompt directing the user to load logs."""
    st.info(
        "No login logs are currently loaded. Go to **Log Analyzer** in the sidebar "
        "to upload a CSV file or load the built-in realistic sample dataset."
    )


def render_datetime_filter(df: pd.DataFrame, key_prefix: str) -> pd.DataFrame:
    """Render a date & time range filter and return the filtered DataFrame."""
    min_ts = df["timestamp"].min().to_pydatetime()
    max_ts = df["timestamp"].max().to_pydatetime()

    if min_ts == max_ts:
        st.caption(f"Time Window: `{min_ts.strftime('%Y-%m-%d %H:%M:%S')}`")
        return df

    with st.expander("Date & Time Range Filter", expanded=False):
        slider_key = f"{key_prefix}_time_slider"
        existing = st.session_state.get(slider_key)
        if existing is not None:
            if (
                not isinstance(existing, tuple)
                or len(existing) != 2
                or existing[0] < min_ts
                or existing[1] > max_ts
                or existing[0] > existing[1]
            ):
                st.session_state[slider_key] = (min_ts, max_ts)

        selected_range = st.slider(
            "Select Time Window",
            min_value=min_ts,
            max_value=max_ts,
            value=(min_ts, max_ts),
            format="YYYY-MM-DD HH:mm",
            key=slider_key,
        )
        filtered = filter_logs_by_timerange(df, selected_range[0], selected_range[1])
        st.caption(
            f"Showing **{len(filtered):,}** of **{len(df):,}** records "
            f"(`{selected_range[0].strftime('%Y-%m-%d %H:%M')}` → "
            f"`{selected_range[1].strftime('%Y-%m-%d %H:%M')}`)"
        )
        return filtered


def style_plotly_fig(fig: go.Figure, title: str, height: int = 360) -> go.Figure:
    """Apply consistent dark SOC styling to a Plotly figure."""
    fig.update_layout(
        template="plotly_dark",
        title=dict(text=title, font=dict(size=15, color="#F9FAFB")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#D1D5DB"),
        height=height,
        margin=dict(l=20, r=20, t=48, b=20),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            bgcolor="rgba(0,0,0,0)",
        ),
    )
    return fig


def render_overview_page() -> None:
    """Render the SOC Overview page with KPIs, date filter, alerts, and session history."""
    render_header(
        "🛡️ CyberGuard SOC — Overview",
        "Authentication telemetry, suspected threat posture, and session analysis history.",
    )

    df = st.session_state.get("logs_df")
    if df is None or df.empty:
        render_no_data_notice()
        return

    filtered_df = render_datetime_filter(df, key_prefix="overview")
    results = (
        run_filtered_analysis(filtered_df)
        if len(filtered_df) != len(df)
        else st.session_state.get("analysis_results")
    )
    if results is None:
        results = run_filtered_analysis(filtered_df)

    kpis = results["kpis"]
    suspicious_df = results["suspicious_ips"]
    threshold = results["threshold"]

    if not suspicious_df.empty:
        top_ip = html.escape(str(suspicious_df.iloc[0]["ip_address"]))
        top_count = int(suspicious_df.iloc[0]["failed_attempts"])
        high_cnt = int((suspicious_df["risk_level"] == "High").sum())
        st.markdown(
            f"""
            <div class="alert-banner-danger">
                <strong>SUSPECTED THREAT ALERT:</strong> Flagged <strong>{len(suspicious_df)}</strong>
                IP address(es) (<strong>{high_cnt}</strong> High Risk) matching threshold (&ge; {threshold}),
                10-minute burst, or username-spraying rules. Highest failed volume from
                <code>{top_ip}</code> (<strong>{top_count}</strong> failed attempts).
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"""
            <div class="alert-banner-safe">
                <strong>ALL CLEAR:</strong> No IP addresses triggered suspected brute-force,
                burst, or username-spraying rules in the selected window.
            </div>
            """,
            unsafe_allow_html=True,
        )

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        render_kpi_card(
            "Total Login Attempts",
            f"{kpis['total_attempts']:,}",
            f"Source: {st.session_state.get('data_source_name') or 'Loaded CSV'}",
        )
    with col2:
        render_kpi_card(
            "Successful Logins",
            f"{kpis['successful_logins']:,}",
            "Authenticated sessions",
            variant="green",
        )
    with col3:
        render_kpi_card(
            "Failed Logins",
            f"{kpis['failed_logins']:,}",
            "Rejected attempts",
            variant="red",
        )
    with col4:
        pct = kpis["failed_percentage"]
        render_kpi_card(
            "Failed Login %",
            f"{pct:.2f}%",
            "Failure ratio",
            variant="red" if pct >= 25.0 else "default",
        )
    with col5:
        render_kpi_card(
            "Unique IP Count",
            f"{kpis['unique_ips']:,}",
            f"{kpis['unique_users']:,} unique user(s)",
        )

    st.markdown("<br>", unsafe_allow_html=True)
    if not suspicious_df.empty:
        st.subheader("Flagged IP Summary (Suspected Indicators)")
        st.dataframe(
            suspicious_df[
                [
                    "ip_address",
                    "risk_level",
                    "failed_attempts",
                    "max_burst_10m",
                    "distinct_users",
                    "triggers",
                    "explanation",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )

    history = st.session_state.get("analysis_history", [])
    if history:
        st.subheader("Session Analysis History")
        history_rows = [
            {
                "Run #": h["run_id"],
                "Analyzed At": h["analyzed_at"],
                "Source": h["source_name"],
                "Threshold": h["threshold"],
                "Total Logs": h["total_attempts"],
                "Failed Logs": h["failed_logins"],
                "Flagged IPs": h["suspicious_count"],
                "High Risk IPs": h["high_risk_count"],
            }
            for h in reversed(history)
        ]
        st.dataframe(
            pd.DataFrame(history_rows), use_container_width=True, hide_index=True
        )

        col_sel, col_btn = st.columns([3, 1])
        with col_sel:
            run_options = {
                f"Run #{h['run_id']} — {h['source_name']} ({h['analyzed_at']}, threshold={h['threshold']})": h
                for h in reversed(history)
            }
            selected_label = st.selectbox(
                "Restore a previous session analysis",
                options=list(run_options.keys()),
                key="history_restore_select",
            )
        with col_btn:
            st.markdown("<br>", unsafe_allow_html=True)
            if st.button("Restore Selected Run", use_container_width=True):
                chosen = run_options[selected_label]
                st.session_state["logs_df"] = chosen["df"].copy()
                st.session_state["data_source_name"] = chosen["source_name"]
                st.session_state["failed_threshold"] = chosen["threshold"]
                st.session_state["burst_threshold"] = chosen["burst_threshold"]
                st.session_state["spray_user_threshold"] = chosen["spray_user_threshold"]
                st.session_state["analysis_results"] = chosen["results"]
                st.success(f"Restored Run #{chosen['run_id']} ({chosen['source_name']}).")
                st.rerun()


def render_log_analyzer_page() -> None:
    """Render CSV upload, sample data loader, strict validation, and preview table."""
    render_header(
        "📂 Log Analyzer",
        "Ingest authentication CSV logs with strict schema, timestamp, and IPv4/IPv6 validation.",
    )

    col_upload, col_sample = st.columns([2, 1])

    with col_upload:
        uploaded_file = st.file_uploader(
            "Upload Login Log CSV (`timestamp`, `username`, `ip_address`, `status`)",
            type=["csv"],
            help="Required columns: timestamp, username, ip_address, status",
        )
        if uploaded_file is not None:
            file_id = f"{uploaded_file.name}:{uploaded_file.size}"
            if file_id != st.session_state.get("last_uploaded_file_id"):
                actor, role = _current_actor()
                try:
                    validated_df = load_and_validate_csv(
                        uploaded_file, filename=uploaded_file.name
                    )
                    st.session_state["logs_df"] = validated_df
                    st.session_state["data_source_name"] = uploaded_file.name
                    st.session_state["last_uploaded_file_id"] = file_id
                    refresh_analysis(record_history=True)
                    evaluate_csv_dataframe(validated_df)
                    log_security_event(
                        "CSV_UPLOAD_ACCEPTED",
                        actor=actor,
                        role=role,
                        outcome="ALLOW",
                        details=f"Loaded {len(validated_df)} rows from {uploaded_file.name}.",
                    )
                    st.success(
                        f"Validated and loaded **{len(validated_df):,}** log records from `{uploaded_file.name}`."
                    )
                except LogValidationError as exc:
                    log_security_event(
                        "UPLOAD_REJECTED",
                        actor=actor,
                        role=role,
                        outcome="DENIED",
                        details=f"Rejected '{uploaded_file.name}': {exc}",
                    )
                    st.error(f"Validation Error: {exc}")

    with col_sample:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.markdown("**Quick Start Sample Dataset**")
        st.caption(
            "Load realistic corporate login traffic mixed with simulated brute-force bursts and spraying."
        )
        if st.button("Load Sample SOC Logs", use_container_width=True, type="primary"):
            sample_raw = generate_sample_logs(seed=42)
            validated_sample = validate_and_clean_logs(sample_raw)
            st.session_state["logs_df"] = validated_sample
            st.session_state["data_source_name"] = "Built-in Sample SOC Logs"
            refresh_analysis(record_history=True)
            evaluate_csv_dataframe(validated_sample)
            st.success(
                f"Loaded **{len(validated_sample):,}** validated sample log records."
            )
        st.download_button(
            label="Download Sample CSV",
            data=generate_sample_logs_csv(seed=42),
            file_name="cyberguard_sample_logs.csv",
            mime="text/csv",
            use_container_width=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

    df = st.session_state.get("logs_df")
    if df is not None and not df.empty:
        st.subheader(
            f"Log Preview ({st.session_state.get('data_source_name', 'Dataset')})"
        )
        status_filter = st.multiselect(
            "Filter by status",
            options=["SUCCESS", "FAILED"],
            default=["SUCCESS", "FAILED"],
        )
        preview_df = df[df["status"].isin(status_filter)] if status_filter else df.iloc[0:0]
        st.dataframe(preview_df, use_container_width=True, hide_index=True)
    else:
        st.info("Upload a CSV file or click **Load Sample SOC Logs** to inspect records.")


def render_suspicious_ips_page() -> None:
    """Render Suspicious IPs detection cards, risk badges, and explanations."""
    render_header(
        "🚨 Suspicious IPs",
        "Suspected brute-force, 10-minute burst, and username-spraying indicators with risk scoring.",
    )

    df = st.session_state.get("logs_df")
    if df is None or df.empty:
        render_no_data_notice()
        return

    new_threshold = st.number_input(
        "Quick-Adjust Failed Login Threshold",
        min_value=1,
        max_value=500,
        value=int(st.session_state["failed_threshold"]),
        step=1,
        help="Minimum number of failed login attempts from a single IP to trigger an alert.",
    )
    if new_threshold != st.session_state["failed_threshold"]:
        st.session_state["failed_threshold"] = int(new_threshold)
        refresh_analysis(record_history=True)

    results = st.session_state.get("analysis_results")
    suspicious_df = results["suspicious_ips"]

    if suspicious_df.empty:
        st.markdown(
            f"""
            <div class="alert-banner-safe">
                No IP addresses triggered suspected threshold (&ge; {new_threshold}),
                10-minute burst, or username-spraying indicators.
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    st.warning(
        f"Flagged **{len(suspicious_df)}** IP(s) with suspected anomalous behavior."
    )

    for _, row in suspicious_df.iterrows():
        risk = str(row["risk_level"])
        badge_cls = {
            "High": "risk-badge-high",
            "Medium": "risk-badge-medium",
        }.get(risk, "risk-badge-low")
        st.markdown(
            f"""
            <div class="soc-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.45rem;">
                    <span style="font-size:1.05rem; font-weight:700; color:#F9FAFB;">
                        <code>{html.escape(str(row['ip_address']))}</code>
                        <span style="font-size:0.8rem; color:#9CA3AF; font-weight:400; margin-left:0.5rem;">
                            [{html.escape(str(row['triggers']))}]
                        </span>
                    </span>
                    <span class="{badge_cls}">{html.escape(risk.upper())} RISK</span>
                </div>
                <div style="color:#FCA5A5; margin-bottom:0.4rem;">
                    {html.escape(str(row['explanation']))}
                </div>
                <div style="font-size:0.84rem; color:#9CA3AF;">
                    Failed Attempts: <strong>{int(row['failed_attempts'])}</strong> &bull;
                    10m Max Burst: <strong>{int(row['max_burst_10m'])}</strong> &bull;
                    Distinct Users: <strong>{int(row['distinct_users'])}</strong> &bull;
                    Targeted Accounts: <code>{html.escape(str(row['targeted_users']))}</code> &bull;
                    Last Seen: {html.escape(str(row['last_seen']))}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.subheader("Detection Table")
    st.dataframe(suspicious_df, use_container_width=True, hide_index=True)


def render_analytics_page() -> None:
    """Render interactive dark-themed Plotly security analytics charts."""
    render_header(
        "📈 Security Analytics",
        "Interactive authentication timelines, success/failure ratios, top offending IPs, and targeted usernames.",
    )

    df = st.session_state.get("logs_df")
    if df is None or df.empty:
        render_no_data_notice()
        return

    filtered_df = render_datetime_filter(df, key_prefix="analytics")
    if filtered_df.empty:
        st.warning("No log records fall inside the selected date/time range.")
        return

    results = run_filtered_analysis(filtered_df)
    kpis = results["kpis"]
    suspicious_df = results["suspicious_ips"]
    username_df = compute_username_analysis(filtered_df)

    # Row 1: Activity Over Time + Success vs Failed Donut
    col_line, col_donut = st.columns([2, 1])

    with col_line:
        span_hours = (
            filtered_df["timestamp"].max() - filtered_df["timestamp"].min()
        ).total_seconds() / 3600.0
        freq = "5min" if span_hours <= 6 else ("1h" if span_hours <= 72 else "1D")
        timeline = (
            filtered_df.assign(bucket=filtered_df["timestamp"].dt.floor(freq))
            .groupby(["bucket", "status"])
            .size()
            .reset_index(name="count")
        )
        fig_line = px.area(
            timeline,
            x="bucket",
            y="count",
            color="status",
            color_discrete_map={"SUCCESS": "#10B981", "FAILED": "#EF4444"},
            labels={"bucket": "Time", "count": "Login Attempts", "status": "Status"},
        )
        fig_line.update_traces(mode="lines+markers", line=dict(width=2))
        style_plotly_fig(fig_line, f"Login Activity Over Time ({freq} buckets)")
        st.plotly_chart(fig_line, use_container_width=True)

    with col_donut:
        ratio_df = pd.DataFrame(
            {
                "Status": ["SUCCESS", "FAILED"],
                "Count": [kpis["successful_logins"], kpis["failed_logins"]],
            }
        )
        fig_donut = px.pie(
            ratio_df,
            names="Status",
            values="Count",
            hole=0.58,
            color="Status",
            color_discrete_map={"SUCCESS": "#10B981", "FAILED": "#EF4444"},
        )
        fig_donut.update_traces(textposition="inside", textinfo="percent+label")
        style_plotly_fig(fig_donut, "Success vs. Failed Ratio")
        st.plotly_chart(fig_donut, use_container_width=True)

    # Row 2: Top Suspicious IPs + Username-Wise Analysis
    col_ips, col_users = st.columns(2)

    with col_ips:
        failed_only = filtered_df[filtered_df["status"] == "FAILED"]
        if failed_only.empty:
            st.info("No failed logins in the selected window to rank by IP.")
        else:
            top_ips = (
                failed_only.groupby("ip_address")
                .size()
                .reset_index(name="failed_attempts")
                .sort_values("failed_attempts", ascending=True)
                .tail(10)
            )
            risk_map = (
                dict(zip(suspicious_df["ip_address"], suspicious_df["risk_level"]))
                if not suspicious_df.empty
                else {}
            )
            top_ips["risk_level"] = top_ips["ip_address"].map(risk_map).fillna("Normal")
            fig_ips = px.bar(
                top_ips,
                x="failed_attempts",
                y="ip_address",
                orientation="h",
                color="risk_level",
                color_discrete_map={
                    "High": "#EF4444",
                    "Medium": "#F59E0B",
                    "Low": "#3B82F6",
                    "Normal": "#4B5563",
                },
                labels={
                    "failed_attempts": "Failed Attempts",
                    "ip_address": "Source IP",
                    "risk_level": "Risk",
                },
            )
            style_plotly_fig(fig_ips, "Top Offending IPs by Failed Attempts")
            st.plotly_chart(fig_ips, use_container_width=True)

    with col_users:
        top_users = username_df.head(10).sort_values("failed_attempts", ascending=True)
        if top_users.empty:
            st.info("No username telemetry available.")
        else:
            fig_users = px.bar(
                top_users,
                x="failed_attempts",
                y="username",
                orientation="h",
                color_discrete_sequence=["#F59E0B"],
                labels={"failed_attempts": "Failed Attempts", "username": "Username"},
            )
            style_plotly_fig(fig_users, "Most Targeted Usernames (Failed Logins)")
            st.plotly_chart(fig_users, use_container_width=True)

    st.subheader("Username-Wise Authentication Breakdown")
    st.dataframe(username_df, use_container_width=True, hide_index=True)


def render_v3_placeholder(
    title: str, subtitle: str, phase_note: str, metric_label: str, metric_value: str
) -> None:
    """Render a clean V3.0 placeholder card wired to live SQLite DB telemetry."""
    render_header(title, subtitle)
    db_summary = get_database_summary()
    col1, col2 = st.columns([2, 1])
    with col1:
        st.markdown(
            f"""
            <div class="soc-card">
                <h4 style="margin-top:0; color:#F9FAFB;">V3.0 Module Ready for Next Phase</h4>
                <p style="color:#D1D5DB; margin-bottom:0.5rem;">{html.escape(phase_note)}</p>
                <p style="color:#9CA3AF; font-size:0.85rem; margin-bottom:0;">
                    SQLite Database: <code>{html.escape(db_summary['db_path'])}</code> (Initialized &amp; Connected)
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        render_kpi_card(
            metric_label,
            metric_value,
            "SQLite3 persistent store",
            variant="green",
        )


def _is_pid_running(pid: int | None) -> bool:
    """Check whether a given OS process ID is currently alive."""
    if not pid or pid <= 0:
        return False
    if sys.platform == "win32":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        if not handle:
            return False
        exit_code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return exit_code.value == 259  # STILL_ACTIVE
    try:
        import os

        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def _start_collector_process(simulate: bool = False) -> int:
    """Spawn collector.py as a detached background subprocess and record its PID."""
    collector_script = Path(__file__).resolve().parent / "collector.py"
    cmd = [sys.executable, str(collector_script), "--interval", "5"]
    if simulate:
        cmd.append("--simulate")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        cmd,
        cwd=str(collector_script.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    update_collector_status(is_running=True, pid=proc.pid)
    return proc.pid


def _stop_collector_process(pid: int | None) -> None:
    """Terminate the running collector.py subprocess and update SQLite status."""
    if pid and _is_pid_running(pid):
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/PID", str(int(pid)), "/F"],
                capture_output=True,
                check=False,
            )
        else:
            import os
            import signal

            os.kill(int(pid), signal.SIGTERM)
    update_collector_status(is_running=False, clear_pid=True)


def _render_live_telemetry_panel() -> None:
    """Render live collector status, KPIs, and 4624/4625 live event feeds."""
    status = get_collector_status()
    pid = status.get("pid")
    is_active = bool(status.get("is_running")) and _is_pid_running(pid)
    if bool(status.get("is_running")) and not is_active:
        status = update_collector_status(is_running=False, clear_pid=True)

    counts = get_event_counts_by_id()
    success_events = get_events(limit=15, event_id=4624)
    failed_events = get_events(limit=15, event_id=4625)
    latest_events = get_events(limit=1)
    latest_ts = latest_events[0]["timestamp"] if latest_events else "No events yet"

    badge_html = (
        '<span class="kpi-value-green">● ACTIVE</span>'
        if is_active
        else '<span class="kpi-value-red">● STOPPED</span>'
    )
    st.markdown(
        f"""
        <div class="soc-card" style="display:flex; justify-content:space-between; align-items:center;">
            <div>
                <div class="kpi-label" style="margin-bottom:0.2rem;">Collector Daemon Status</div>
                <div style="font-size:1.35rem; font-weight:700;">{badge_html}</div>
            </div>
            <div style="text-align:right; color:#9CA3AF; font-size:0.88rem;">
                PID: <code>{html.escape(str(pid if is_active else 'N/A'))}</code> &bull;
                Last Poll: <code>{html.escape(str(status.get('last_poll_time') or 'Never'))}</code> &bull;
                Total Collected: <strong>{int(status.get('total_collected', 0)):,}</strong>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Latest Event Timestamp", str(latest_ts), "Most recent DB event")
    with c2:
        render_kpi_card(
            "Successful Logins (4624)",
            f"{counts.get(4624, 0):,}",
            "Windows Event ID 4624",
            variant="green",
        )
    with c3:
        render_kpi_card(
            "Failed Logins (4625)",
            f"{counts.get(4625, 0):,}",
            "Windows Event ID 4625",
            variant="red",
        )
    with c4:
        critical_cnt = counts.get(4740, 0) + counts.get(1102, 0) + counts.get(4719, 0)
        render_kpi_card(
            "Lockout / Audit Alerts",
            f"{critical_cnt:,}",
            "IDs 4740, 1102, 4719",
            variant="red" if critical_cnt > 0 else "default",
        )

    st.markdown("<br>", unsafe_allow_html=True)
    col_ok, col_fail = st.columns(2)
    with col_ok:
        st.subheader("Live Successful Logins (4624)")
        if success_events:
            st.dataframe(
                pd.DataFrame(success_events)[
                    ["timestamp", "username", "ip_address", "source"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No Event ID 4624 records collected yet.")

    with col_fail:
        st.subheader("Live Failed Logins (4625)")
        if failed_events:
            st.dataframe(
                pd.DataFrame(failed_events)[
                    ["timestamp", "username", "ip_address", "raw_details"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No Event ID 4625 records collected yet.")


def render_live_monitor_page() -> None:
    """Render Live Monitor with collector process controls, live feeds, and 5s auto-refresh."""
    render_header(
        "📡 Live Monitor",
        "Control the background Windows Event Log collector and monitor real-time 4624/4625 feeds.",
    )

    status = get_collector_status()
    pid = status.get("pid")
    is_active = bool(status.get("is_running")) and _is_pid_running(pid)

    actor, role = _current_actor()
    can_manage_collector = has_permission(role, "manage_collector")
    if not can_manage_collector:
        st.info("Viewer Mode: Only `Admin` users can start or stop the background collector.")

    col_start, col_stop, col_sim, col_auto = st.columns([1.2, 1.2, 1.5, 1.5])
    with col_sim:
        simulate_mode = st.checkbox(
            "Simulate Mode (No Admin needed)",
            value=False,
            disabled=not can_manage_collector,
            help="Generate realistic simulated Security events. Real mode also auto-falls back if non-Admin.",
        )
    with col_start:
        if st.button(
            "▶ Start Monitoring",
            type="primary",
            use_container_width=True,
            disabled=is_active or not can_manage_collector,
        ):
            new_pid = _start_collector_process(simulate=simulate_mode)
            log_security_event(
                "COLLECTOR_STARTED",
                actor=actor,
                role=role,
                outcome="ALLOW",
                details=f"Started collector.py PID={new_pid} simulate={simulate_mode}",
            )
            st.success(f"Collector started (PID {new_pid}).")
            st.rerun()
    with col_stop:
        if st.button(
            "⏹ Stop Monitoring",
            use_container_width=True,
            disabled=(not is_active) or not can_manage_collector,
        ):
            _stop_collector_process(pid)
            log_security_event(
                "COLLECTOR_STOPPED",
                actor=actor,
                role=role,
                outcome="ALLOW",
                details=f"Stopped collector.py PID={pid}",
            )
            st.warning("Collector stopped.")
            st.rerun()
    with col_auto:
        auto_refresh = st.toggle(
            "Auto-refresh (5s)",
            value=is_active,
            help="Automatically poll SQLite every 5 seconds while collector is active.",
        )

    if auto_refresh and is_active:
        @st.fragment(run_every=5)
        def _auto_refresh_fragment() -> None:
            _render_live_telemetry_panel()

        _auto_refresh_fragment()
    else:
        _render_live_telemetry_panel()


def render_alert_center_page() -> None:
    """Render Phase 6 Alert Center with KPIs, filters, and SQLite triage actions."""
    render_header(
        "🔔 Alert Center",
        "Automated threat alerts from Windows Events & CSV logs with analyst triage workflow.",
    )

    actor, role = _current_actor()
    can_triage = has_permission(role, "triage_alerts")
    if not can_triage:
        st.info("Viewer Mode: Alert scanning and triage actions require the `Admin` role.")

    col_scan, _ = st.columns([1.6, 3.4])
    with col_scan:
        if st.button("🔍 Scan Events & Logs for Alerts", type="primary", use_container_width=True, disabled=not can_triage):
            created = evaluate_sqlite_events()
            csv_df = st.session_state.get("logs_df")
            if csv_df is not None and not csv_df.empty:
                created.extend(evaluate_csv_dataframe(csv_df))
            log_security_event(
                "ALERT_SCAN",
                actor=actor,
                role=role,
                outcome="ALLOW",
                details=f"Manual alert scan generated {len(created)} alert(s).",
            )
            if created:
                st.success(f"Generated **{len(created)}** new alert(s).")
            else:
                st.info("Scan complete — no new duplicate-free alerts detected.")

    summary = get_alert_summary_counts()
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Total Alerts", f"{summary['total']:,}", "All stored alerts")
    with c2:
        render_kpi_card("High Severity", f"{summary['High']:,}", "Critical / Brute-force", variant="red")
    with c3:
        render_kpi_card("Medium Severity", f"{summary['Medium']:,}", "Burst / Spraying", variant="amber")
    with c4:
        render_kpi_card("Low Severity", f"{summary['Low']:,}", "Off-hours / Isolated", variant="blue")
    with c5:
        render_kpi_card("Unresolved (New)", f"{summary['New']:,}", "Awaiting triage", variant="red" if summary["New"] > 0 else "green")

    st.markdown("<br>", unsafe_allow_html=True)
    f_sev, f_stat = st.columns(2)
    with f_sev:
        selected_severities = st.multiselect(
            "Filter by Severity",
            options=["High", "Medium", "Low"],
            default=["High", "Medium", "Low"],
        )
    with f_stat:
        selected_statuses = st.multiselect(
            "Filter by Status",
            options=["New", "Acknowledged", "Resolved", "False Positive"],
            default=["New", "Acknowledged", "Resolved", "False Positive"],
        )

    all_alerts = get_alerts(limit=300)
    filtered_alerts = [
        a
        for a in all_alerts
        if a["severity"] in selected_severities and a["status"] in selected_statuses
    ]

    if not filtered_alerts:
        st.info(
            "No alerts match the current filters. Load logs in **Log Analyzer** or run the "
            "**Live Monitor** collector, then click **Scan Events & Logs for Alerts**."
        )
        return

    st.caption(f"Showing **{len(filtered_alerts)}** alert(s)")
    for alert in filtered_alerts:
        aid = int(alert["id"])
        sev = str(alert["severity"])
        stat = str(alert["status"])
        sev_cls = {
            "High": "risk-badge-high",
            "Medium": "risk-badge-medium",
        }.get(sev, "risk-badge-low")
        stat_color = {
            "New": "#EF4444",
            "Acknowledged": "#F59E0B",
            "Resolved": "#10B981",
            "False Positive": "#6B7280",
        }.get(stat, "#9CA3AF")

        st.markdown(
            f"""
            <div class="soc-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.4rem;">
                    <span style="font-size:1.03rem; font-weight:700; color:#F9FAFB;">
                        #{aid} &mdash; {html.escape(str(alert['title']))}
                    </span>
                    <div>
                        <span class="{sev_cls}">{html.escape(sev.upper())}</span>
                        <span style="margin-left:0.45rem; font-size:0.78rem; font-weight:700; color:{stat_color}; border:1px solid {stat_color}; padding:0.15rem 0.55rem; border-radius:999px;">
                            {html.escape(stat.upper())}
                        </span>
                    </div>
                </div>
                <div style="color:#E5E7EB; margin-bottom:0.35rem;">
                    {html.escape(str(alert['detection_reason']))}
                </div>
                <div style="font-size:0.83rem; color:#9CA3AF;">
                    Timestamp: <code>{html.escape(str(alert['timestamp']))}</code> &bull;
                    Target User: <code>{html.escape(str(alert['username']))}</code> &bull;
                    Source IP: <code>{html.escape(str(alert['ip_address']))}</code>
                    {f" &bull; Notes: <em>{html.escape(str(alert['notes']))}</em>" if alert.get('notes') else ""}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        act_note, act_ack, act_res, act_fp = st.columns([2.4, 1, 1, 1.2])
        with act_note:
            note_val = st.text_input(
                "Analyst Note",
                value=str(alert.get("notes") or ""),
                key=f"alert_note_{aid}",
                label_visibility="collapsed",
                placeholder="Optional analyst note...",
            )
        with act_ack:
            if st.button("Acknowledge", key=f"ack_{aid}", use_container_width=True, disabled=(stat == "Acknowledged") or not can_triage):
                update_alert_status(aid, "Acknowledged", notes=note_val)
                log_security_event("ALERT_TRIAGE", actor=actor, role=role, outcome="ALLOW", details=f"Alert #{aid} -> Acknowledged")
                st.rerun()
        with act_res:
            if st.button("Resolve", key=f"res_{aid}", use_container_width=True, disabled=(stat == "Resolved") or not can_triage):
                update_alert_status(aid, "Resolved", notes=note_val)
                log_security_event("ALERT_TRIAGE", actor=actor, role=role, outcome="ALLOW", details=f"Alert #{aid} -> Resolved")
                st.rerun()
        with act_fp:
            if st.button("False Positive", key=f"fp_{aid}", use_container_width=True, disabled=(stat == "False Positive") or not can_triage):
                update_alert_status(aid, "False Positive", notes=note_val)
                log_security_event("ALERT_TRIAGE", actor=actor, role=role, outcome="ALLOW", details=f"Alert #{aid} -> False Positive")
                st.rerun()


def render_windows_events_page() -> None:
    """Render searchable, filterable Windows Security Events explorer from SQLite."""
    render_header(
        "🪟 Windows Events",
        "Search and filter collected Windows Security Events (4624, 4625, 4740, 1102, 4719).",
    )

    counts = get_event_counts_by_id()
    total_events = sum(counts.values())
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Stored Events", f"{total_events:,}", "SQLite events table")
    with c2:
        render_kpi_card("4624 (Logon OK)", f"{counts.get(4624, 0):,}", "Successful", variant="green")
    with c3:
        render_kpi_card("4625 (Logon Fail)", f"{counts.get(4625, 0):,}", "Failed", variant="red")
    with c4:
        render_kpi_card(
            "4740 / 1102 / 4719",
            f"{counts.get(4740, 0) + counts.get(1102, 0) + counts.get(4719, 0):,}",
            "Lockout & Audit events",
        )

    st.markdown("<br>", unsafe_allow_html=True)
    f1, f2, f3, f4 = st.columns([2, 1.5, 1.5, 1])
    with f1:
        selected_ids = st.multiselect(
            "Filter by Event ID",
            options=[4624, 4625, 4740, 1102, 4719],
            default=[4624, 4625, 4740, 1102, 4719],
        )
    with f2:
        user_query = st.text_input("Search Username", placeholder="e.g., admin")
    with f3:
        ip_query = st.text_input("Search IP Address", placeholder="e.g., 185.220")
    with f4:
        row_limit = st.number_input("Max Rows", min_value=25, max_value=1000, value=200, step=25)

    if not selected_ids:
        st.info("Select at least one Event ID to view records.")
        return

    events = get_events(
        limit=int(row_limit),
        event_ids=selected_ids,
        username=user_query or None,
        ip_address=ip_query or None,
    )
    if events:
        df_events = pd.DataFrame(events)[
            ["timestamp", "event_id", "event_type", "username", "ip_address", "source", "raw_details"]
        ]
        st.dataframe(df_events, use_container_width=True, hide_index=True)
    else:
        st.info(
            "No matching Windows Security Events found in SQLite. "
            "Start the collector on **Live Monitor** to ingest events."
        )


def render_incident_history_page() -> None:
    """Render Phase 7 Incident History with Date/User/IP filters and Investigation Notes."""
    render_header(
        "🗂️ Incident History",
        "Multi-dimensional historical event & alert explorer with persistent SQLite investigation notes.",
    )

    all_alerts = get_alerts(limit=500)
    all_events = get_events(limit=500)
    all_incidents = get_incidents(limit=200)

    # Multi-dimensional filters: Date-wise, User-wise, IP-wise
    f_date, f_user, f_ip = st.columns([2, 1.5, 1.5])
    with f_date:
        date_range = st.date_input(
            "Date-wise Filter",
            value=(),
            help="Select a start and end date (or leave empty for all dates).",
        )
    with f_user:
        user_filter = st.text_input("User-wise Filter", placeholder="e.g., admin")
    with f_ip:
        ip_filter = st.text_input("IP-wise Filter", placeholder="e.g., 185.220")

    def _matches_filters(row: dict) -> bool:
        ts_str = str(row.get("timestamp", ""))[:10]
        if isinstance(date_range, tuple) and len(date_range) == 2:
            if ts_str < date_range[0].strftime("%Y-%m-%d") or ts_str > date_range[1].strftime("%Y-%m-%d"):
                return False
        elif isinstance(date_range, tuple) and len(date_range) == 1:
            if ts_str != date_range[0].strftime("%Y-%m-%d"):
                return False
        if user_filter and user_filter.strip().lower() not in str(row.get("username", "")).lower():
            return False
        if ip_filter and ip_filter.strip() not in str(row.get("ip_address", "")):
            return False
        return True

    filtered_alerts = [a for a in all_alerts if _matches_filters(a)]
    filtered_events = [e for e in all_events if _matches_filters(e)]

    c1, c2, c3 = st.columns(3)
    with c1:
        render_kpi_card("Matching Alerts", f"{len(filtered_alerts):,}", "SQLite alerts")
    with c2:
        render_kpi_card("Matching Events", f"{len(filtered_events):,}", "SQLite events")
    with c3:
        render_kpi_card("Saved Incident Cases", f"{len(all_incidents):,}", "SQLite incidents")

    st.markdown("<br>", unsafe_allow_html=True)
    if filtered_alerts:
        st.subheader("Inspect Alert & Save Investigation Notes")
        alert_options = {
            f"#{a['id']} [{a['severity']}] {a['title']} — {a['ip_address']} ({a['timestamp']})": a
            for a in filtered_alerts
        }
        selected_label = st.selectbox(
            "Select an Alert to Investigate",
            options=list(alert_options.keys()),
        )
        chosen_alert = alert_options[selected_label]
        chosen_aid = int(chosen_alert["id"])

        # Timeline events matching this alert's IP or username
        timeline = [
            e
            for e in all_events
            if e["ip_address"] == chosen_alert["ip_address"]
            or e["username"] == chosen_alert["username"]
        ]

        col_tl, col_case = st.columns([1.4, 1])
        with col_tl:
            st.markdown(f"**Related Event Timeline (`{chosen_alert['ip_address']}` / `{chosen_alert['username']}`)**")
            if timeline:
                st.dataframe(
                    pd.DataFrame(timeline[:30])[
                        ["timestamp", "event_id", "event_type", "username", "ip_address", "raw_details"]
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info("No matching raw events in SQLite for this alert yet.")

        with col_case:
            existing_inc = next(
                (inc for inc in all_incidents if int(inc["alert_id"]) == chosen_aid),
                None,
            )
            st.markdown("**Persistent Investigation Notes**")
            with st.form(f"incident_form_{chosen_aid}"):
                summary_val = st.text_input(
                    "Incident Summary",
                    value=str(existing_inc["summary"]) if existing_inc else str(chosen_alert["title"]),
                )
                status_opts = ["Open", "Investigating", "Escalated", "Closed"]
                curr_stat = str(existing_inc["analyst_status"]) if existing_inc else "Open"
                stat_idx = status_opts.index(curr_stat) if curr_stat in status_opts else 0
                analyst_stat = st.selectbox("Analyst Status", options=status_opts, index=stat_idx)
                notes_val = st.text_area(
                    "Investigation Notes",
                    value=str(existing_inc["investigation_notes"]) if existing_inc else "",
                    height=130,
                    placeholder="Document root cause, IP block actions, MFA verification...",
                )
                actor, role = _current_actor()
                can_edit_inc = has_permission(role, "manage_incidents")
                if st.form_submit_button("Save Incident Notes", type="primary", use_container_width=True, disabled=not can_edit_inc):
                    if existing_inc:
                        update_incident(
                            int(existing_inc["id"]),
                            analyst_status=analyst_stat,
                            investigation_notes=notes_val,
                            summary=summary_val,
                        )
                        log_security_event("INCIDENT_UPDATED", actor=actor, role=role, outcome="ALLOW", details=f"Updated Incident #{existing_inc['id']}")
                        st.success(f"Updated Incident #{existing_inc['id']} in SQLite.")
                    else:
                        new_inc_id = create_incident(
                            alert_id=chosen_aid,
                            summary=summary_val,
                            investigation_notes=notes_val,
                            analyst_status=analyst_stat,
                        )
                        log_security_event("INCIDENT_CREATED", actor=actor, role=role, outcome="ALLOW", details=f"Created Incident #{new_inc_id} for Alert #{chosen_aid}")
                        st.success(f"Created Incident #{new_inc_id} linked to Alert #{chosen_aid}.")
                    st.rerun()
    else:
        st.info("No alerts match the selected Date / User / IP filters.")

    if all_incidents:
        st.subheader("All Saved Investigation Cases")
        st.dataframe(
            pd.DataFrame(all_incidents)[
                ["id", "updated_at", "alert_id", "analyst_status", "summary", "investigation_notes", "alert_ip", "alert_username"]
            ],
            use_container_width=True,
            hide_index=True,
        )


def render_reports_page() -> None:
    """Render Phase 7 Scoped Security Reports with 1-click CSV and PDF exports."""
    render_header(
        "📄 Security Reports",
        "Generate Daily, Weekly, Failed Login, and Suspicious Alert reports in CSV or PDF format.",
    )

    selected_scope = st.selectbox("Select Report Scope", options=list(REPORT_SCOPES))
    csv_df = st.session_state.get("logs_df")
    report_data = build_scoped_report_data(scope=selected_scope, csv_df=csv_df)

    kpis = report_data["kpis"]
    sev = report_data["severity_counts"]
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Events in Scope", f"{kpis['total_events']:,}", selected_scope)
    with c2:
        render_kpi_card("Successful (4624)", f"{kpis['successful_logins']:,}", "Logons", variant="green")
    with c3:
        render_kpi_card("Failed (4625)", f"{kpis['failed_logins']:,}", "Failures", variant="red")
    with c4:
        render_kpi_card(
            "Alerts in Scope",
            f"{kpis['total_alerts']:,}",
            f"H:{sev['High']} | M:{sev['Medium']} | L:{sev['Low']}",
            variant="red" if sev["High"] > 0 else "default",
        )

    st.markdown("<br>", unsafe_allow_html=True)
    col_csv, col_pdf, col_md = st.columns(3)
    slug = selected_scope.lower().split("(")[0].strip().replace(" ", "_").replace("&", "and")
    with col_csv:
        st.download_button(
            label="⬇️ Export CSV Report",
            data=export_report_csv_bytes(report_data),
            file_name=f"cyberguard_{slug}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with col_pdf:
        st.download_button(
            label="⬇️ Export Executive PDF",
            data=export_report_pdf_bytes(report_data),
            file_name=f"cyberguard_{slug}.pdf",
            mime="application/pdf",
            use_container_width=True,
            type="primary",
        )
    with col_md:
        results = st.session_state.get("analysis_results")
        source_name = st.session_state.get("data_source_name") or "SQLite + Session Logs"
        if results is not None:
            md_text = generate_executive_report(results, source_name=source_name)
        else:
            md_text = (
                f"# CyberGuard SOC V3.0 — {selected_scope}\n\n"
                f"- Generated: {report_data['generated_at']}\n"
                f"- Events: {kpis['total_events']}\n"
                f"- Alerts: {kpis['total_alerts']} (High: {sev['High']}, Medium: {sev['Medium']}, Low: {sev['Low']})\n"
            )
        st.download_button(
            label="⬇️ Export Markdown Summary",
            data=md_text.encode("utf-8"),
            file_name=f"cyberguard_{slug}.md",
            mime="text/markdown",
            use_container_width=True,
        )

    if not report_data["alerts_df"].empty:
        st.subheader("Alerts in Report Scope")
        st.dataframe(report_data["alerts_df"], use_container_width=True, hide_index=True)

    if not report_data["events_df"].empty:
        st.subheader("Events in Report Scope")
        st.dataframe(report_data["events_df"].head(200), use_container_width=True, hide_index=True)


def render_security_center_page() -> None:
    """Render CyberGuard Security Center: Health Dashboard, MFA, Users, Backups & Audit Logs."""
    render_header(
        "🛡️ CyberGuard Security Center",
        "Application security posture, MFA enrollment, user access control, backups, and audit logs.",
    )

    actor, role = _current_actor()
    is_admin = has_permission(role, "manage_security")
    checks = get_security_health_checks()

    pass_cnt = sum(1 for c in checks if c["status"] == "PASS")
    warn_cnt = sum(1 for c in checks if c["status"] == "WARN")
    fail_cnt = sum(1 for c in checks if c["status"] == "FAIL")

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Security Checks", f"{len(checks)}", "Active posture controls")
    with k2:
        render_kpi_card("Healthy (PASS)", f"{pass_cnt}", "Verified controls", variant="green")
    with k3:
        render_kpi_card("Warnings (WARN)", f"{warn_cnt}", "Recommended hardening", variant="amber")
    with k4:
        render_kpi_card("Critical (FAIL)", f"{fail_cnt}", "Requires attention", variant="red" if fail_cnt > 0 else "green")

    st.subheader("Security Health Dashboard")
    for chk in checks:
        st_val = chk["status"]
        badge_color = {"PASS": "#10B981", "WARN": "#F59E0B", "FAIL": "#EF4444"}.get(st_val, "#9CA3AF")
        st.markdown(
            f"""
            <div class="soc-card" style="display:flex; justify-content:space-between; align-items:center; padding:0.85rem 1.15rem;">
                <div>
                    <strong style="color:#F9FAFB;">{html.escape(chk['domain'])}</strong>
                    <div style="color:#9CA3AF; font-size:0.85rem; margin-top:0.2rem;">{html.escape(chk['detail'])}</div>
                </div>
                <span style="color:{badge_color}; border:1px solid {badge_color}; padding:0.2rem 0.65rem; border-radius:999px; font-size:0.78rem; font-weight:700;">
                    {html.escape(st_val)}
                </span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)
    col_mfa, col_backup = st.columns(2)

    with col_mfa:
        st.subheader("Multi-Factor Authentication (TOTP)")
        user_rec = get_user_by_username(actor)
        mfa_on = bool(user_rec and user_rec.get("mfa_enabled"))
        if mfa_on:
            st.success(f"MFA is **ENABLED** for `{actor}`.")
            if st.button("Disable MFA for Current Account"):
                update_user_mfa(actor, None, False)
                log_security_event(
                    "MFA_DISABLED", actor=actor, role=role, outcome="ALLOW", details="User disabled TOTP MFA."
                )
                st.rerun()
        else:
            st.info(f"MFA is currently **disabled** for `{actor}`.")
            if st.button("Generate TOTP MFA Secret"):
                st.session_state["pending_mfa_secret"] = generate_mfa_secret()
            pending_sec = st.session_state.get("pending_mfa_secret")
            if pending_sec:
                st.code(pending_sec, language=None)
                st.caption("Authenticator URI:")
                st.code(get_totp_uri(actor, pending_sec), language=None)
                verify_code = st.text_input("Enter 6-digit code to activate MFA", max_chars=6)
                if st.button("Verify & Enable MFA", type="primary"):
                    if verify_totp_code(pending_sec, verify_code):
                        update_user_mfa(actor, pending_sec, True)
                        st.session_state["pending_mfa_secret"] = None
                        log_security_event(
                            "MFA_ENABLED", actor=actor, role=role, outcome="ALLOW", details="User enabled TOTP MFA."
                        )
                        st.success("TOTP MFA enabled!")
                        st.rerun()
                    else:
                        st.error("Invalid 6-digit TOTP code.")

    with col_backup:
        st.subheader("Database Backup & Users")
        if is_admin:
            if st.button("💾 Create Secure SQLite Backup", type="primary", use_container_width=True):
                backup_path = create_secure_backup()
                log_security_event(
                    "DB_BACKUP",
                    actor=actor,
                    role=role,
                    outcome="ALLOW",
                    details=f"Created integrity-verified backup: {backup_path.name}",
                )
                st.success(f"Backup created: `{backup_path.name}` (restricted permissions).")

            with st.expander("Create New User Account"):
                with st.form("create_user_form"):
                    new_u = st.text_input("New Username")
                    new_p = st.text_input("Password (min 8 chars)", type="password")
                    new_r = st.selectbox("Role", options=["Viewer", "Admin"])
                    if st.form_submit_button("Create User"):
                        try:
                            create_user(new_u, hash_password(new_p), role=new_r)
                            log_security_event(
                                "USER_CREATED",
                                actor=actor,
                                role=role,
                                outcome="ALLOW",
                                details=f"Created user '{new_u.strip()}' with role '{new_r}'.",
                            )
                            st.success(f"Created user `{new_u.strip()}` ({new_r}).")
                            st.rerun()
                        except Exception as exc:
                            st.error(f"Could not create user: {exc}")
        else:
            st.info("Viewer Mode: Database backup and user management require the `Admin` role.")

    if is_admin:
        st.subheader("Registered Accounts")
        st.dataframe(pd.DataFrame(list_users()), use_container_width=True, hide_index=True)

        st.subheader("Application Security Audit Logs")
        audit_rows = get_audit_logs(limit=100)
        if audit_rows:
            st.dataframe(
                pd.DataFrame(audit_rows)[
                    ["timestamp", "event_type", "actor", "role", "outcome", "details"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No security audit events recorded yet.")


def render_settings_page() -> None:
    """Render persistent detection thresholds and session controls."""
    render_header(
        "⚙️ Settings",
        "Configure CyberGuard detection thresholds and manage session state.",
    )

    actor, role = _current_actor()
    can_modify = has_permission(role, "modify_settings")
    if not can_modify:
        st.info("Viewer Mode: Only `Admin` users can modify detection thresholds or clear session data.")

    st.markdown('<div class="soc-card">', unsafe_allow_html=True)
    with st.form("soc_settings_form"):
        threshold_val = st.number_input(
            "Failed Login Threshold",
            min_value=1,
            max_value=500,
            value=int(st.session_state["failed_threshold"]),
            step=1,
            disabled=not can_modify,
            help="IPs with failed login attempts >= this value are flagged.",
        )
        burst_val = st.number_input(
            "10-Minute Burst Threshold",
            min_value=2,
            max_value=200,
            value=int(st.session_state["burst_threshold"]),
            step=1,
            disabled=not can_modify,
            help="IPs with >= this many failed logins in any 10-minute rolling window are flagged.",
        )
        spray_val = st.number_input(
            "Username Spraying Threshold (Distinct Accounts)",
            min_value=2,
            max_value=100,
            value=int(st.session_state["spray_user_threshold"]),
            step=1,
            disabled=not can_modify,
            help="IPs targeting >= this many distinct usernames with failed attempts are flagged.",
        )
        submitted = st.form_submit_button("Save Settings", type="primary", disabled=not can_modify)
        if submitted and can_modify:
            st.session_state["failed_threshold"] = int(threshold_val)
            st.session_state["burst_threshold"] = int(burst_val)
            st.session_state["spray_user_threshold"] = int(spray_val)
            refresh_analysis(record_history=True)
            log_security_event(
                "SETTINGS_CHANGED",
                actor=actor,
                role=role,
                outcome="ALLOW",
                details=f"Updated thresholds: failed={threshold_val}, burst={burst_val}, spray={spray_val}",
            )
            st.success("Detection thresholds updated and analysis refreshed.")
    st.markdown("</div>", unsafe_allow_html=True)

    if st.button("Clear Loaded Log Data & History", disabled=not can_modify):
        st.session_state["logs_df"] = None
        st.session_state["data_source_name"] = None
        st.session_state["last_uploaded_file_id"] = None
        st.session_state["analysis_results"] = None
        st.session_state["analysis_history"] = []
        log_security_event(
            "SESSION_DATA_CLEARED",
            actor=actor,
            role=role,
            outcome="ALLOW",
            details="Cleared loaded CSV dataset and session analysis history.",
        )
        st.success("Cleared loaded log dataset and session history.")


def render_about_page() -> None:
    """Render CyberGuard V3.0 architecture, Windows Event IDs, and Admin vs. Simulation guide."""
    render_header(
        "ℹ️ About CyberGuard",
        "Version 3.0 — Real-Time Windows SOC Dashboard & Authentication Log Analyzer.",
    )
    st.markdown(
        """
        <div class="soc-card">
            <h4 style="margin-top:0; color:#F9FAFB;">V3.0 Architecture</h4>
            <ul style="color:#D1D5DB; line-height:1.7;">
                <li><strong>Decoupled Collector (<code>collector.py</code>):</strong> Runs independently
                via PowerShell <code>Get-WinEvent</code> polling every 5 seconds, deduplicating and storing
                Windows Security events into <code>data/cyberguard.db</code> (SQLite3 WAL mode).</li>
                <li><strong>Automated Threat Engine (<code>utils/alert_engine.py</code>):</strong>
                Evaluates incoming SQLite events and CSV logs against High/Medium/Low rules with
                15-minute incident deduplication.</li>
                <li><strong>Streamlit SOC Console (<code>app.py</code>):</strong> 11-page dark-mode
                dashboard covering CSV analytics, Live Monitor, Alert Center, Windows Events,
                Incident History, and Scoped CSV/PDF Reporting.</li>
            </ul>
        </div>
        <div class="soc-card">
            <h4 style="margin-top:0; color:#F9FAFB;">Windows Event ID Reference</h4>
            <table style="width:100%; border-collapse:collapse; color:#D1D5DB; font-size:0.9rem;">
                <tr style="border-bottom:1px solid #374151; text-align:left;">
                    <th style="padding:6px;">Event ID</th>
                    <th style="padding:6px;">Category</th>
                    <th style="padding:6px;">SOC Significance</th>
                </tr>
                <tr style="border-bottom:1px solid #1F2937;">
                    <td style="padding:6px;"><code>4624</code></td>
                    <td style="padding:6px;">Successful Logon</td>
                    <td style="padding:6px;">Baseline authentication &amp; off-hours monitoring</td>
                </tr>
                <tr style="border-bottom:1px solid #1F2937;">
                    <td style="padding:6px;"><code>4625</code></td>
                    <td style="padding:6px;">Failed Logon</td>
                    <td style="padding:6px;">Brute-force bursts (5-9 Medium, &ge;10 High) &amp; password spraying</td>
                </tr>
                <tr style="border-bottom:1px solid #1F2937;">
                    <td style="padding:6px;"><code>4740</code></td>
                    <td style="padding:6px;">Account Lockout</td>
                    <td style="padding:6px;">High-severity alert indicating repeated authentication failures</td>
                </tr>
                <tr style="border-bottom:1px solid #1F2937;">
                    <td style="padding:6px;"><code>1102</code></td>
                    <td style="padding:6px;">Audit Log Cleared</td>
                    <td style="padding:6px;">Critical tamper alert (High Severity)</td>
                </tr>
                <tr>
                    <td style="padding:6px;"><code>4719</code></td>
                    <td style="padding:6px;">Audit Policy Changed</td>
                    <td style="padding:6px;">High-severity defense evasion / policy modification alert</td>
                </tr>
            </table>
        </div>
        <div class="soc-card">
            <h4 style="margin-top:0; color:#F9FAFB;">Administrator Privileges vs. Simulation Mode</h4>
            <ul style="color:#D1D5DB; line-height:1.7; margin-bottom:0;">
                <li><strong>Real Windows Security Logs:</strong> Reading the Windows <code>Security</code>
                event log requires running PowerShell/Streamlit as <strong>Administrator</strong>.</li>
                <li><strong>Simulation Mode (<code>--simulate</code>):</strong> If run without Administrator
                rights (or when <em>Simulate Mode</em> is checked on <strong>Live Monitor</strong>),
                <code>collector.py</code> gracefully generates realistic simulated Security events for safe testing.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    inject_soc_theme()
    init_session_state()

    auth_user = st.session_state.get("auth_user")
    if auth_user is not None:
        if is_session_expired(
            st.session_state.get("last_activity_ts"),
            timeout_minutes=int(st.session_state.get("session_timeout_minutes", 30)),
        ):
            log_security_event(
                "SESSION_TIMEOUT",
                actor=str(auth_user.get("username", "unknown")),
                role=str(auth_user.get("role", "Viewer")),
                outcome="EXPIRED",
                details="Session expired due to inactivity.",
            )
            st.session_state["auth_user"] = None
            st.session_state["last_activity_ts"] = None
            st.warning("Your session expired due to inactivity. Please sign in again.")
            render_login_gate()
            return
        st.session_state["last_activity_ts"] = time.time()
    else:
        render_login_gate()
        return

    actor, role = _current_actor()

    with st.sidebar:
        st.markdown("## 🛡️ CyberGuard")
        st.caption(f"SOC Console v3.0 • **{html.escape(actor)}** (`{html.escape(role)}`)")
        if st.button("🚪 Logout", use_container_width=True):
            log_security_event(
                "LOGOUT",
                actor=actor,
                role=role,
                outcome="ALLOW",
                details="User logged out.",
            )
            st.session_state["auth_user"] = None
            st.session_state["last_activity_ts"] = None
            st.rerun()
        st.divider()

        if st.session_state["active_page"] not in PAGES:
            st.session_state["active_page"] = "Overview"

        selected_page = st.radio(
            "Navigation",
            options=PAGES,
            key="active_page",
            label_visibility="collapsed",
        )

        st.divider()
        source = st.session_state.get("data_source_name")
        threshold = st.session_state.get("failed_threshold", 5)
        history_len = len(st.session_state.get("analysis_history", []))
        st.caption(f"**Dataset:** {source if source else 'None loaded'}")
        st.caption(f"**Threshold:** {threshold} failed attempts")
        st.caption(f"**Session Runs:** {history_len}")
        st.caption("**SQLite DB:** `data/cyberguard.db`")

    page_handlers = {
        "Overview": render_overview_page,
        "Log Analyzer": render_log_analyzer_page,
        "Suspicious IPs": render_suspicious_ips_page,
        "Analytics": render_analytics_page,
        "Live Monitor": render_live_monitor_page,
        "Alert Center": render_alert_center_page,
        "Windows Events": render_windows_events_page,
        "Incident History": render_incident_history_page,
        "Reports": render_reports_page,
        "Security Center": render_security_center_page,
        "Settings": render_settings_page,
        "About": render_about_page,
    }
    try:
        page_handlers[selected_page]()
    except Exception as exc:
        log_security_event(
            "APP_ERROR",
            actor=actor,
            role=role,
            outcome="ERROR",
            details=f"Unhandled error on page '{selected_page}': {type(exc).__name__}",
        )
        st.error(
            "An unexpected error occurred while rendering this view. "
            "The event has been recorded in the security audit log."
        )


if __name__ == "__main__":
    main()
