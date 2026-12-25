"""Unit tests for CyberGuard v2.0 log validation, detection rules, and reporting."""

from __future__ import annotations

from datetime import datetime
import io

import pandas as pd
import pytest

from utils.analyzer import (
    LogValidationError,
    analyze_logs,
    classify_ip_risk,
    compute_kpis,
    compute_max_burst_in_window,
    compute_username_analysis,
    detect_suspicious_ips,
    filter_logs_by_timerange,
    generate_executive_report,
    load_and_validate_csv,
    validate_and_clean_logs,
)
from utils.sample_data import generate_sample_logs, generate_sample_logs_csv


def _make_valid_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "timestamp": "2026-12-12 09:00:00",
                "username": "alice",
                "ip_address": "10.0.0.1",
                "status": "SUCCESS",
            },
            {
                "timestamp": "2026-12-12 09:01:00",
                "username": "admin",
                "ip_address": "192.168.1.45",
                "status": "FAILED",
            },
            {
                "timestamp": "2026-12-12 09:02:00",
                "username": "admin",
                "ip_address": "192.168.1.45",
                "status": "FAILED",
            },
            {
                "timestamp": "2026-12-12 09:03:00",
                "username": "root",
                "ip_address": "192.168.1.45",
                "status": "FAILED",
            },
        ]
    )


def test_validate_and_clean_logs_success() -> None:
    df = _make_valid_df()
    cleaned = validate_and_clean_logs(df)
    assert len(cleaned) == 4
    assert list(cleaned.columns) == ["timestamp", "username", "ip_address", "status"]
    assert pd.api.types.is_datetime64_any_dtype(cleaned["timestamp"])
    assert set(cleaned["status"].unique()) == {"SUCCESS", "FAILED"}


def test_missing_columns_raises_validation_error() -> None:
    df = pd.DataFrame({"timestamp": ["2026-12-12 09:00:00"], "username": ["alice"]})
    with pytest.raises(LogValidationError, match="Missing required column"):
        validate_and_clean_logs(df)


def test_invalid_ip_address_raises_validation_error() -> None:
    df = _make_valid_df()
    df.loc[1, "ip_address"] = "999.999.1.1"
    with pytest.raises(LogValidationError, match="Invalid IP address format"):
        validate_and_clean_logs(df)


def test_ipv6_address_is_accepted() -> None:
    df = _make_valid_df()
    df.loc[0, "ip_address"] = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    cleaned = validate_and_clean_logs(df)
    assert "2001:db8:85a3::8a2e:370:7334" in cleaned["ip_address"].values


def test_corrupted_or_empty_csv_raises_validation_error() -> None:
    empty_buf = io.StringIO("")
    with pytest.raises(LogValidationError, match="empty"):
        load_and_validate_csv(empty_buf)

    malformed_buf = io.StringIO('timestamp,username,ip_address,status\n"unclosed,quote,10.0.0.1,FAILED\n')
    with pytest.raises(LogValidationError, match="Malformed|Corrupted|Missing|Invalid"):
        load_and_validate_csv(malformed_buf)


def test_invalid_status_raises_validation_error() -> None:
    df = _make_valid_df()
    df.loc[0, "status"] = "UNKNOWN_STATE"
    with pytest.raises(LogValidationError, match="Invalid login status"):
        validate_and_clean_logs(df)


def test_compute_kpis_metrics() -> None:
    cleaned = validate_and_clean_logs(_make_valid_df())
    kpis = compute_kpis(cleaned)
    assert kpis["total_attempts"] == 4
    assert kpis["successful_logins"] == 1
    assert kpis["failed_logins"] == 3
    assert kpis["failed_percentage"] == 75.0
    assert kpis["unique_ips"] == 2
    assert kpis["unique_users"] == 3


def test_detect_suspicious_ips_threshold_filtering() -> None:
    cleaned = validate_and_clean_logs(_make_valid_df())
    flagged_at_3 = detect_suspicious_ips(
        cleaned, threshold=3, burst_threshold=10, spray_user_threshold=10
    )
    assert len(flagged_at_3) == 1
    assert flagged_at_3.iloc[0]["ip_address"] == "192.168.1.45"
    assert flagged_at_3.iloc[0]["failed_attempts"] == 3
    assert "Suspected" in flagged_at_3.iloc[0]["explanation"]

    flagged_at_5 = detect_suspicious_ips(
        cleaned, threshold=5, burst_threshold=10, spray_user_threshold=10
    )
    assert flagged_at_5.empty


def test_ten_minute_burst_detection() -> None:
    timestamps = [
        "2026-12-12 10:00:00",
        "2026-12-12 10:02:00",
        "2026-12-12 10:04:00",
        "2026-12-12 10:06:00",
        "2026-12-12 10:08:00",
        "2026-12-12 10:30:00",
    ]
    assert compute_max_burst_in_window(timestamps, window_minutes=10) == 5

    burst_df = pd.DataFrame(
        [
            {
                "timestamp": ts,
                "username": "svc_acct",
                "ip_address": "198.51.100.22",
                "status": "FAILED",
            }
            for ts in timestamps[:5]
        ]
    )
    cleaned = validate_and_clean_logs(burst_df)
    flagged = detect_suspicious_ips(
        cleaned, threshold=10, burst_threshold=5, burst_window_minutes=10, spray_user_threshold=5
    )
    assert len(flagged) == 1
    assert flagged.iloc[0]["max_burst_10m"] == 5
    assert "10m Burst" in flagged.iloc[0]["triggers"]


def test_username_spraying_detection() -> None:
    spray_df = pd.DataFrame(
        [
            {
                "timestamp": f"2026-12-12 11:0{i}:00",
                "username": f"user_{i}",
                "ip_address": "203.0.113.50",
                "status": "FAILED",
            }
            for i in range(3)
        ]
    )
    cleaned = validate_and_clean_logs(spray_df)
    flagged = detect_suspicious_ips(
        cleaned, threshold=10, burst_threshold=10, spray_user_threshold=3
    )
    assert len(flagged) == 1
    assert flagged.iloc[0]["distinct_users"] == 3
    assert "Username Spraying" in flagged.iloc[0]["triggers"]


def test_risk_level_classification() -> None:
    assert classify_ip_risk(failed_attempts=3, max_burst_10m=3, distinct_users=2, threshold=5) == "Low"
    assert classify_ip_risk(failed_attempts=6, max_burst_10m=5, distinct_users=2, threshold=5) == "Medium"
    assert classify_ip_risk(failed_attempts=12, max_burst_10m=10, distinct_users=4, threshold=5) == "High"


def test_filter_logs_by_timerange_and_report_generation() -> None:
    cleaned = validate_and_clean_logs(_make_valid_df())
    filtered = filter_logs_by_timerange(
        cleaned,
        start_dt=datetime(2026, 12, 12, 9, 1, 0),
        end_dt=datetime(2026, 12, 12, 9, 2, 0),
    )
    assert len(filtered) == 2

    results = analyze_logs(cleaned, threshold=3)
    report = generate_executive_report(results, source_name="unit_test.csv")
    assert "CyberGuard SOC — Executive Security Summary Report" in report
    assert "192.168.1.45" in report
    assert "Disclaimer" in report

    user_stats = compute_username_analysis(cleaned)
    assert user_stats.iloc[0]["username"] == "admin"
    assert user_stats.iloc[0]["failed_attempts"] == 2


def test_sample_data_loads_and_triggers_alerts() -> None:
    csv_bytes = generate_sample_logs_csv(seed=42)
    cleaned = load_and_validate_csv(io.BytesIO(csv_bytes))
    results = analyze_logs(cleaned, threshold=5)
    assert results["kpis"]["total_attempts"] == len(generate_sample_logs(seed=42))
    suspicious = results["suspicious_ips"]
    assert len(suspicious) >= 3
    assert "185.220.101.45" in suspicious["ip_address"].values
    assert set(suspicious["risk_level"]).issubset({"Low", "Medium", "High"})


def test_duplicate_columns_raises_validation_error() -> None:
    df = pd.DataFrame([[1, 2, 3, 4]], columns=["timestamp", "username", "ip_address", "Status"])
    df["status"] = "FAILED"
    with pytest.raises(LogValidationError, match="Duplicate column name"):
        validate_and_clean_logs(df)


def test_streamlit_all_pages_render_without_exception() -> None:
    from pathlib import Path
    from streamlit.testing.v1 import AppTest

    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15)
    at.run()
    assert not at.exception

    # Authenticate through login gate as Admin
    at.text_input[0].set_value("admin")
    at.text_input[1].set_value("CyberGuard!Admin2026")
    at.button[0].click().run()
    assert not at.exception

    # Navigate to Log Analyzer and load sample logs
    at.sidebar.radio[0].set_value("Log Analyzer").run()
    assert not at.exception
    at.main.button[0].click().run()
    assert not at.exception

    # Visit all 12 V3.0 + Security Center pages with data loaded
    all_pages = [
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
    assert list(at.sidebar.radio[0].options) == all_pages
    for page in all_pages:
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception, f"Exception on page {page}: {at.exception}"
