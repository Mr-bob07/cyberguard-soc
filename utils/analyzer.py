"""Log parsing, strict validation, and v2.0 threat detection for CyberGuard."""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timedelta
import io
import ipaddress
from pathlib import Path
import re
from typing import Any, IO, Union

import pandas as pd

REQUIRED_COLUMNS: tuple[str, ...] = ("timestamp", "username", "ip_address", "status")
VALID_STATUSES: frozenset[str] = frozenset({"SUCCESS", "FAILED"})
ALLOWED_UPLOAD_EXTENSIONS: frozenset[str] = frozenset({".csv"})
MAX_UPLOAD_BYTES: int = 10 * 1024 * 1024  # 10 MB
MAX_UPLOAD_ROWS: int = 100_000
CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
STATUS_ALIASES: dict[str, str] = {
    "SUCCESS": "SUCCESS",
    "SUCCEEDED": "SUCCESS",
    "OK": "SUCCESS",
    "PASS": "SUCCESS",
    "FAILED": "FAILED",
    "FAIL": "FAILED",
    "FAILURE": "FAILED",
    "DENIED": "FAILED",
}
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._@\-]+$")


class LogValidationError(ValueError):
    """Raised when uploaded or provided login log data fails strict validation."""


def _validate_ip(value: Any) -> str:
    """Validate and normalize an IPv4/IPv6 address string."""
    if pd.isna(value):
        raise ValueError("missing IP address")
    raw = str(value).strip()
    if not raw:
        raise ValueError("empty IP address")
    ip_obj = ipaddress.ip_address(raw)
    return str(ip_obj)


def sanitize_csv_cell(value: Any) -> Any:
    """Strip control characters and neutralize CSV/Excel formula injection."""
    if not isinstance(value, str):
        return value
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if cleaned.startswith(CSV_FORMULA_PREFIXES):
        cleaned = "'" + cleaned
    return cleaned


def _normalize_status(value: Any) -> str:
    """Normalize and validate login status values."""
    if pd.isna(value):
        raise ValueError("missing status")
    raw = str(value).strip().upper()
    normalized = STATUS_ALIASES.get(raw)
    if normalized not in VALID_STATUSES:
        raise ValueError(f"unsupported status '{value}'")
    return normalized


def validate_and_clean_logs(df: pd.DataFrame) -> pd.DataFrame:
    """Validate required schema, timestamps, IP addresses, usernames, and statuses.

    Returns a cleaned copy of the DataFrame with normalized column names and types.
    Raises LogValidationError with a descriptive message on any validation failure.
    """
    if df is None or not isinstance(df, pd.DataFrame):
        raise LogValidationError("Invalid log data: expected a tabular dataset.")

    if df.empty:
        raise LogValidationError("The CSV file contains no log rows.")

    cleaned = df.copy()
    cleaned.columns = [str(col).strip().lower() for col in cleaned.columns]
    if cleaned.columns.duplicated().any():
        dupes = sorted(set(cleaned.columns[cleaned.columns.duplicated()].tolist()))
        raise LogValidationError(
            f"Duplicate column name(s) detected after normalization: {', '.join(dupes)}."
        )

    missing_cols = [col for col in REQUIRED_COLUMNS if col not in cleaned.columns]
    if missing_cols:
        raise LogValidationError(
            f"Missing required column(s): {', '.join(missing_cols)}. "
            f"Expected columns: {', '.join(REQUIRED_COLUMNS)}."
        )

    parsed_ts = pd.to_datetime(cleaned["timestamp"], errors="coerce")
    invalid_ts_idx = cleaned.index[parsed_ts.isna()].tolist()
    if invalid_ts_idx:
        sample_rows = [f"row {idx + 2}" for idx in invalid_ts_idx[:5]]
        raise LogValidationError(
            f"Invalid or missing timestamp in {len(invalid_ts_idx)} row(s) "
            f"(e.g., {', '.join(sample_rows)})."
        )
    cleaned["timestamp"] = parsed_ts

    usernames = cleaned["username"].astype(str).str.strip()
    invalid_user_mask = (
        cleaned["username"].isna()
        | (usernames == "")
        | (~usernames.str.match(USERNAME_PATTERN))
    )
    if invalid_user_mask.any():
        bad_idx = cleaned.index[invalid_user_mask].tolist()
        sample_rows = [f"row {idx + 2}" for idx in bad_idx[:5]]
        raise LogValidationError(
            f"Invalid or empty username in {len(bad_idx)} row(s) "
            f"(e.g., {', '.join(sample_rows)})."
        )
    cleaned["username"] = usernames

    normalized_ips: list[str] = []
    invalid_ips: list[str] = []
    for idx, raw_ip in enumerate(cleaned["ip_address"]):
        try:
            normalized_ips.append(_validate_ip(raw_ip))
        except ValueError:
            invalid_ips.append(f"row {idx + 2} ('{raw_ip}')")

    if invalid_ips:
        preview = ", ".join(invalid_ips[:5])
        suffix = f" (+{len(invalid_ips) - 5} more)" if len(invalid_ips) > 5 else ""
        raise LogValidationError(
            f"Invalid IP address format detected in {len(invalid_ips)} row(s): "
            f"{preview}{suffix}."
        )
    cleaned["ip_address"] = normalized_ips

    normalized_statuses: list[str] = []
    invalid_statuses: list[str] = []
    for idx, raw_status in enumerate(cleaned["status"]):
        try:
            normalized_statuses.append(_normalize_status(raw_status))
        except ValueError:
            invalid_statuses.append(f"row {idx + 2} ('{raw_status}')")

    if invalid_statuses:
        preview = ", ".join(invalid_statuses[:5])
        suffix = (
            f" (+{len(invalid_statuses) - 5} more)"
            if len(invalid_statuses) > 5
            else ""
        )
        raise LogValidationError(
            f"Invalid login status in {len(invalid_statuses)} row(s): "
            f"{preview}{suffix}. Allowed values: SUCCESS, FAILED."
        )
    cleaned["status"] = normalized_statuses

    cleaned = cleaned.sort_values("timestamp", ascending=False).reset_index(drop=True)
    # Sanitize any extra string columns against control chars / formula injection
    for col in cleaned.columns:
        if col not in ("timestamp", "ip_address", "status") and cleaned[col].dtype == object:
            cleaned[col] = cleaned[col].apply(sanitize_csv_cell)
    return cleaned


def load_and_validate_csv(
    source: Union[str, IO[bytes], IO[str]],
    filename: str | None = None,
    max_bytes: int = MAX_UPLOAD_BYTES,
    max_rows: int = MAX_UPLOAD_ROWS,
) -> pd.DataFrame:
    """Read a CSV file or file-like buffer in memory and run strict security validation."""
    if filename is not None:
        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            raise LogValidationError(
                f"Unsupported file type '{ext or 'none'}'. Only .csv files are allowed."
            )

    try:
        if isinstance(source, (str, Path)):
            raw_bytes = Path(source).read_bytes()
        elif hasattr(source, "getvalue"):
            raw_val = source.getvalue()
            raw_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else bytes(raw_val)
        else:
            if hasattr(source, "seek"):
                source.seek(0)
            raw_val = source.read()
            raw_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else bytes(raw_val)

        if len(raw_bytes) == 0:
            raise LogValidationError(
                "The uploaded CSV file is empty or contains no parseable columns."
            )
        if len(raw_bytes) > max_bytes:
            raise LogValidationError(
                f"File size ({len(raw_bytes):,} bytes) exceeds the maximum allowed "
                f"limit of {max_bytes:,} bytes."
            )
        if b"\x00" in raw_bytes:
            raise LogValidationError(
                "Binary or null-byte content detected. Only valid UTF-8 CSV text files are allowed."
            )

        text_data = raw_bytes.decode("utf-8")
        raw_df = pd.read_csv(io.StringIO(text_data), nrows=max_rows + 1)
    except LogValidationError:
        raise
    except pd.errors.EmptyDataError as exc:
        raise LogValidationError(
            "The uploaded CSV file is empty or contains no parseable columns."
        ) from exc
    except pd.errors.ParserError as exc:
        raise LogValidationError(
            f"Corrupted or malformed CSV file: {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise LogValidationError(
            "Unable to decode CSV file. Please ensure it is UTF-8 encoded."
        ) from exc
    except Exception as exc:  # pragma: no cover - defensive fallback
        raise LogValidationError(f"Failed to read CSV file: {exc}") from exc

    if len(raw_df) > max_rows:
        raise LogValidationError(
            f"CSV row count exceeds the maximum allowed limit of {max_rows:,} rows."
        )

    return validate_and_clean_logs(raw_df)


def filter_logs_by_timerange(
    df: pd.DataFrame,
    start_dt: datetime | pd.Timestamp | None,
    end_dt: datetime | pd.Timestamp | None,
) -> pd.DataFrame:
    """Filter a validated log DataFrame to an inclusive [start_dt, end_dt] window."""
    if df is None or df.empty:
        return df
    filtered = df
    if start_dt is not None:
        filtered = filtered[filtered["timestamp"] >= pd.Timestamp(start_dt)]
    if end_dt is not None:
        filtered = filtered[filtered["timestamp"] <= pd.Timestamp(end_dt)]
    return filtered.reset_index(drop=True)


def compute_kpis(df: pd.DataFrame) -> dict[str, Any]:
    """Compute core SOC KPI metrics from a validated login log DataFrame."""
    if df is None or df.empty:
        return {
            "total_attempts": 0,
            "successful_logins": 0,
            "failed_logins": 0,
            "failed_percentage": 0.0,
            "unique_ips": 0,
            "unique_users": 0,
        }

    status_counts = Counter(df["status"].tolist())
    total = len(df)
    success = status_counts.get("SUCCESS", 0)
    failed = status_counts.get("FAILED", 0)
    failed_pct = round((failed / total) * 100.0, 2) if total > 0 else 0.0

    return {
        "total_attempts": total,
        "successful_logins": success,
        "failed_logins": failed,
        "failed_percentage": failed_pct,
        "unique_ips": int(df["ip_address"].nunique()),
        "unique_users": int(df["username"].nunique()),
    }


def compute_max_burst_in_window(
    timestamps: list[pd.Timestamp] | pd.Series, window_minutes: int = 10
) -> int:
    """Return the maximum number of events within any rolling window_minutes span."""
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1.")
    sorted_ts = sorted(pd.Timestamp(ts) for ts in timestamps)
    if not sorted_ts:
        return 0

    window_delta = timedelta(minutes=window_minutes)
    dq: deque[pd.Timestamp] = deque()
    max_count = 0
    for ts in sorted_ts:
        dq.append(ts)
        while dq and (ts - dq[0]) > window_delta:
            dq.popleft()
        if len(dq) > max_count:
            max_count = len(dq)
    return max_count


def classify_ip_risk(
    failed_attempts: int,
    max_burst_10m: int,
    distinct_users: int,
    threshold: int = 5,
) -> str:
    """Classify a flagged IP into 'Low', 'Medium', or 'High' risk."""
    score = 0
    if failed_attempts >= threshold * 2:
        score += 2
    elif failed_attempts >= threshold:
        score += 1

    if max_burst_10m >= 10:
        score += 2
    elif max_burst_10m >= 5:
        score += 1

    if distinct_users >= 5:
        score += 2
    elif distinct_users >= 3:
        score += 1

    if score >= 4:
        return "High"
    if score >= 2:
        return "Medium"
    return "Low"


def detect_suspicious_ips(
    df: pd.DataFrame,
    threshold: int = 5,
    burst_threshold: int = 5,
    burst_window_minutes: int = 10,
    spray_user_threshold: int = 3,
) -> pd.DataFrame:
    """Detect IPs exhibiting suspected brute-force, burst, or username-spraying patterns.

    An IP is flagged if any of the following suspected indicators triggers:
    - Failed login count >= threshold
    - >= burst_threshold failed logins within any burst_window_minutes rolling window
    - Attempts across >= spray_user_threshold distinct usernames
    """
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")
    if burst_threshold < 1:
        raise ValueError("Burst threshold must be at least 1.")
    if spray_user_threshold < 1:
        raise ValueError("Spray user threshold must be at least 1.")

    columns = [
        "ip_address",
        "failed_attempts",
        "total_attempts",
        "max_burst_10m",
        "distinct_users",
        "targeted_users",
        "triggers",
        "risk_level",
        "last_seen",
        "explanation",
    ]

    if df is None or df.empty:
        return pd.DataFrame(columns=columns)

    rows: list[dict[str, Any]] = []
    for ip_addr, ip_df in df.groupby("ip_address"):
        total_attempts = len(ip_df)
        failed_df = ip_df[ip_df["status"] == "FAILED"]
        failed_attempts = len(failed_df)
        distinct_users = int(ip_df["username"].nunique())
        targeted_users = ", ".join(sorted(set(ip_df["username"].tolist())))
        max_burst = (
            compute_max_burst_in_window(
                failed_df["timestamp"].tolist(), window_minutes=burst_window_minutes
            )
            if failed_attempts > 0
            else 0
        )
        last_seen = ip_df["timestamp"].max()

        triggers: list[str] = []
        reasons: list[str] = []
        if failed_attempts >= threshold:
            triggers.append("Threshold Breach")
            reasons.append(
                f"recorded {failed_attempts} failed logins (threshold: {threshold})"
            )
        if max_burst >= burst_threshold:
            triggers.append(f"{burst_window_minutes}m Burst")
            reasons.append(
                f"triggered {max_burst} failed logins within a {burst_window_minutes}-minute window"
            )
        if distinct_users >= spray_user_threshold and failed_attempts > 0:
            triggers.append("Username Spraying")
            reasons.append(
                f"targeted {distinct_users} distinct usernames"
            )

        if not triggers:
            continue

        risk_level = classify_ip_risk(
            failed_attempts=failed_attempts,
            max_burst_10m=max_burst,
            distinct_users=distinct_users,
            threshold=threshold,
        )
        explanation = (
            f"Suspected malicious activity from IP {ip_addr}: "
            + "; ".join(reasons)
            + "."
        )

        rows.append(
            {
                "ip_address": ip_addr,
                "failed_attempts": failed_attempts,
                "total_attempts": total_attempts,
                "max_burst_10m": max_burst,
                "distinct_users": distinct_users,
                "targeted_users": targeted_users,
                "triggers": ", ".join(triggers),
                "risk_level": risk_level,
                "last_seen": last_seen,
                "explanation": explanation,
            }
        )

    if not rows:
        return pd.DataFrame(columns=columns)

    risk_order = {"High": 0, "Medium": 1, "Low": 2}
    result_df = pd.DataFrame(rows)
    result_df["_risk_sort"] = result_df["risk_level"].map(risk_order)
    result_df = (
        result_df.sort_values(
            by=["_risk_sort", "failed_attempts", "max_burst_10m", "last_seen"],
            ascending=[True, False, False, False],
        )
        .drop(columns=["_risk_sort"])
        .reset_index(drop=True)
    )
    return result_df


def compute_username_analysis(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate total, successful, and failed login attempts per username."""
    columns = ["username", "total_attempts", "failed_attempts", "successful_logins", "unique_ips"]
    if df is None or df.empty:
        return pd.DataFrame(columns=columns)

    grouped = (
        df.groupby("username")
        .agg(
            total_attempts=("status", "size"),
            failed_attempts=("status", lambda s: int((s == "FAILED").sum())),
            successful_logins=("status", lambda s: int((s == "SUCCESS").sum())),
            unique_ips=("ip_address", "nunique"),
        )
        .reset_index()
        .sort_values(by=["failed_attempts", "total_attempts"], ascending=[False, False])
        .reset_index(drop=True)
    )
    return grouped[columns]


def analyze_logs(
    df: pd.DataFrame,
    threshold: int = 5,
    burst_threshold: int = 5,
    burst_window_minutes: int = 10,
    spray_user_threshold: int = 3,
) -> dict[str, Any]:
    """Run full v2.0 analysis and return KPIs, suspicious IPs, user stats, and metadata."""
    kpis = compute_kpis(df)
    suspicious_df = detect_suspicious_ips(
        df,
        threshold=threshold,
        burst_threshold=burst_threshold,
        burst_window_minutes=burst_window_minutes,
        spray_user_threshold=spray_user_threshold,
    )
    username_df = compute_username_analysis(df)
    return {
        "kpis": kpis,
        "suspicious_ips": suspicious_df,
        "username_stats": username_df,
        "threshold": threshold,
        "burst_threshold": burst_threshold,
        "burst_window_minutes": burst_window_minutes,
        "spray_user_threshold": spray_user_threshold,
        "analyzed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def generate_executive_report(
    analysis_results: dict[str, Any],
    source_name: str = "Loaded Dataset",
) -> str:
    """Build a formatted Markdown executive security summary report."""
    kpis = analysis_results["kpis"]
    suspicious_df: pd.DataFrame = analysis_results["suspicious_ips"]
    analyzed_at = analysis_results.get("analyzed_at", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    threshold = analysis_results.get("threshold", 5)

    risk_counts = (
        suspicious_df["risk_level"].value_counts().to_dict()
        if not suspicious_df.empty
        else {}
    )
    high_cnt = risk_counts.get("High", 0)
    med_cnt = risk_counts.get("Medium", 0)
    low_cnt = risk_counts.get("Low", 0)

    lines = [
        "# CyberGuard SOC — Executive Security Summary Report",
        "",
        f"- **Generated At:** {analyzed_at}",
        f"- **Dataset Source:** {source_name}",
        f"- **Failed Login Threshold:** {threshold} attempts",
        "",
        "## 1. Authentication Telemetry KPIs",
        f"- **Total Login Attempts:** {kpis['total_attempts']:,}",
        f"- **Successful Logins:** {kpis['successful_logins']:,}",
        f"- **Failed Logins:** {kpis['failed_logins']:,}",
        f"- **Failed Login Percentage:** {kpis['failed_percentage']:.2f}%",
        f"- **Unique Source IPs:** {kpis['unique_ips']:,}",
        f"- **Unique Usernames:** {kpis['unique_users']:,}",
        "",
        "## 2. Risk Breakdown (Suspected Indicators)",
        f"- **Total Flagged IPs:** {len(suspicious_df)}",
        f"- **High Risk:** {high_cnt}",
        f"- **Medium Risk:** {med_cnt}",
        f"- **Low Risk:** {low_cnt}",
        "",
        "## 3. Flagged IP Details",
    ]

    if suspicious_df.empty:
        lines.append("No suspicious IP activity met the configured detection rules.")
    else:
        for _, row in suspicious_df.iterrows():
            lines.append(
                f"- **[{row['risk_level']}] `{row['ip_address']}`** — "
                f"Failed: {int(row['failed_attempts'])}, "
                f"10m Burst: {int(row['max_burst_10m'])}, "
                f"Targeted Users: {int(row['distinct_users'])} "
                f"({row['triggers']}). {row['explanation']}"
            )

    lines.extend(
        [
            "",
            "---",
            "*Disclaimer: Findings represent suspected anomalous patterns based on "
            "threshold, burst, and username-spraying heuristics and should be correlated "
            "with network and identity telemetry before taking enforcement action.*",
        ]
    )
    return "\n".join(lines)
