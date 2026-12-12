from datetime import datetime, timedelta

from src.detector import detect_brute_force


def test_brute_force_detection():
    now = datetime.now()

    events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.168.1.50",
            "timestamp": (now - timedelta(minutes=2)).isoformat()
        }
        for _ in range(5)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Brute Force Attack"
    assert alerts[0]["source_ip"] == "192.168.1.50"
    assert alerts[0]["severity"] == "HIGH"


def test_no_alert_for_few_failed_logins():
    now = datetime.now()

    events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.168.1.60",
            "timestamp": (now - timedelta(minutes=2)).isoformat()
        }
        for _ in range(3)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 0


def test_old_events_are_ignored():
    now = datetime.now()

    events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.168.1.70",
            "timestamp": (now - timedelta(minutes=15)).isoformat()
        }
        for _ in range(5)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 0