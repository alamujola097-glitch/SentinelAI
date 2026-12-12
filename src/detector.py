from collections import defaultdict
from datetime import datetime, timedelta

from src.config import (
    MAX_FAILED_LOGINS,
    FAILED_LOGIN_WINDOW_MINUTES,
)


def parse_event_timestamp(value):
    """Convert an event timestamp into a local datetime."""

    if isinstance(value, datetime):
        timestamp = value
    elif isinstance(value, str):
        timestamp = datetime.fromisoformat(value)
    else:
        return None

    # Normalise timezone-aware timestamps to local time.
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone().replace(tzinfo=None)

    return timestamp


def detect_brute_force(events, now=None):
    """
    Detect repeated failed login attempts from the same IP.

    Events must contain:
    - event_type
    - source_ip
    - timestamp (ISO 8601 string or datetime)
    """

    if now is None:
        now = datetime.now()

    if now.tzinfo is not None:
        now = now.astimezone().replace(tzinfo=None)

    failed_attempts = defaultdict(list)
    alerts = []

    time_window = timedelta(
        minutes=FAILED_LOGIN_WINDOW_MINUTES
    )

    for event in events:
        if event.get("event_type") != "failed_login":
            continue

        ip_address = event.get("source_ip")
        timestamp = parse_event_timestamp(
            event.get("timestamp")
        )

        if not ip_address or timestamp is None:
            continue

        if timedelta(0) <= now - timestamp <= time_window:
            failed_attempts[ip_address].append(timestamp)

    for ip_address, timestamps in failed_attempts.items():
        if len(timestamps) >= MAX_FAILED_LOGINS:
            alerts.append({
                "alert_type": "Brute Force Attack",
                "source_ip": ip_address,
                "failed_attempts": len(timestamps),
                "severity": "HIGH",
                "timestamp": now.isoformat(),
            })

    return alerts