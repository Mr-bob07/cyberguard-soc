"""Realistic sample login log generator for CyberGuard."""

from __future__ import annotations

from datetime import datetime, timedelta
import random

import pandas as pd


NORMAL_USERS = [
    "alice.chen",
    "bob.martinez",
    "carol.patel",
    "david.kim",
    "emma.wilson",
    "frank.okafor",
    "grace.liu",
    "henry.novak",
]

NORMAL_IPS = [
    "10.20.4.15",
    "10.20.4.22",
    "10.20.8.104",
    "172.16.12.8",
    "172.16.12.44",
    "192.168.10.31",
    "192.168.10.58",
]

ATTACK_PROFILES = [
    {
        "ip": "185.220.101.45",
        "failed_count": 14,
        "targets": ["admin", "root", "alice.chen", "svc_deploy"],
    },
    {
        "ip": "45.155.205.91",
        "failed_count": 9,
        "targets": ["admin", "sysadmin", "backup_admin"],
    },
    {
        "ip": "192.168.1.45",
        "failed_count": 6,
        "targets": ["david.kim", "emma.wilson"],
    },
    {
        "ip": "203.0.113.77",
        "failed_count": 3,
        "targets": ["grace.liu"],
    },
]


def generate_sample_logs(seed: int = 42) -> pd.DataFrame:
    """Generate a realistic login log DataFrame with normal and brute-force activity."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 12, 8, 0, 0)
    records: list[dict[str, str]] = []

    # Normal corporate logins (mostly SUCCESS, occasional typo FAILED)
    for idx in range(75):
        ts = base_time + timedelta(minutes=rng.randint(0, 240), seconds=rng.randint(0, 59))
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(NORMAL_IPS)
        status = "FAILED" if rng.random() < 0.08 else "SUCCESS"
        records.append(
            {
                "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
                "username": user,
                "ip_address": ip,
                "status": status,
            }
        )

    # Brute-force / credential-stuffing bursts
    for profile_idx, profile in enumerate(ATTACK_PROFILES):
        burst_start = base_time + timedelta(minutes=25 + profile_idx * 35)
        for attempt in range(profile["failed_count"]):
            ts = burst_start + timedelta(seconds=attempt * rng.randint(4, 15))
            records.append(
                {
                    "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
                    "username": rng.choice(profile["targets"]),
                    "ip_address": profile["ip"],
                    "status": "FAILED",
                }
            )

    df = pd.DataFrame(records)
    df = df.sort_values("timestamp", ascending=False).reset_index(drop=True)
    return df


def generate_sample_logs_csv(seed: int = 42) -> bytes:
    """Return UTF-8 CSV bytes for the generated sample login logs."""
    df = generate_sample_logs(seed=seed)
    return df.to_csv(index=False).encode("utf-8")
