import pytest

from src.anomaly_detector import (
    train_anomaly_detector,
    detect_anomalies,
)


def create_baseline():
    """Generate ordinary security activity for model training."""

    events = []

    for i in range(30):
        source_ip = f"192.168.1.{i + 1}"

        for j in range(i % 4 + 1):
            events.append({
                "event_type": "successful_login",
                "source_ip": source_ip,
                "username": f"user{i}_{j}",
            })

        for j in range(i % 3):
            events.append({
                "event_type": "failed_login",
                "source_ip": source_ip,
                "username": f"user{i}_{j}",
            })

    return events


def test_normal_login_is_classified_as_normal():
    model = train_anomaly_detector(create_baseline())

    events = [{
        "event_type": "successful_login",
        "source_ip": "192.168.1.60",
        "username": "user1",
    }]

    results = detect_anomalies(model, events)

    assert len(results) == 1
    assert results[0]["anomaly"] is False
    assert results[0]["anomaly_status"] == "Normal"


def test_repeated_failed_logins_are_detected():
    model = train_anomaly_detector(create_baseline())

    events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.168.1.50",
            "username": f"admin{i}",
        }
        for i in range(8)
    ]

    results = detect_anomalies(model, events)

    assert len(results) == 1
    assert results[0]["anomaly"] is True
    assert results[0]["anomaly_status"] == "Anomaly"


def test_insufficient_training_data_is_rejected():
    events = [
        {
            "event_type": "successful_login",
            "source_ip": "192.168.1.10",
            "username": "user1",
        }
    ]

    with pytest.raises(ValueError):
        train_anomaly_detector(events)



def test_anomaly_results_include_explanations_and_severity():
    model = train_anomaly_detector(create_baseline())

    events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.168.1.50",
            "username": f"admin{i}",
        }
        for i in range(8)
    ]

    results = detect_anomalies(model, events)

    assert results[0]["severity"] == "HIGH"
    assert results[0]["reason"]
    assert results[0]["recommended_action"]


def test_normal_results_include_low_severity():
    model = train_anomaly_detector(create_baseline())

    events = [{
        "event_type": "successful_login",
        "source_ip": "192.168.1.60",
        "username": "user1",
    }]

    results = detect_anomalies(model, events)

    assert results[0]["severity"] == "LOW"
    assert results[0]["reason"]
    assert results[0]["recommended_action"]
