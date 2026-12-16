import pandas as pd

from sklearn.ensemble import IsolationForest


def prepare_features(events):
    """
    Convert security events into behavioural features
    grouped by source IP address.
    """

    records = {}

    for event in events:
        source_ip = event.get("source_ip") or "unknown"

        if source_ip not in records:
            records[source_ip] = {
                "source_ip": source_ip,
                "failed_logins": 0,
                "successful_logins": 0,
                "usernames": set(),
                "event_types": set(),
            }

        event_type = event.get("event_type")

        if event_type == "failed_login":
            records[source_ip]["failed_logins"] += 1

        elif event_type == "successful_login":
            records[source_ip]["successful_logins"] += 1

        username = event.get("username")

        if username:
            records[source_ip]["usernames"].add(username)

        if event_type:
            records[source_ip]["event_types"].add(event_type)

    features = []

    for record in records.values():
        features.append({
            "failed_logins": record["failed_logins"],
            "successful_logins": record["successful_logins"],
            "unique_usernames": len(record["usernames"]),
            "unique_event_types": len(record["event_types"]),
        })

    return pd.DataFrame(features, index=list(records.keys()))

def train_anomaly_detector(training_events):
    """
    Train an Isolation Forest model using baseline security activity.
    """

    features = prepare_features(training_events)

    if len(features) < 2:
        raise ValueError(
            "At least two source IP groups are required to train the model."
        )

    model = IsolationForest(
       contamination=0.05,
        random_state=42
    )

    model.fit(features)

    return model



def detect_anomalies(model, events):
    """
    Identify unusual source IP activity using the trained model
    and generate explanations for detection results.
    """

    if not events:
        return []

    features = prepare_features(events)

    if features.empty:
        return []

    predictions = model.predict(features)
    anomaly_scores = model.decision_function(features)

    results = []

    for source_ip, (_, row), prediction, score in zip(
        features.index,
        features.iterrows(),
        predictions,
        anomaly_scores
    ):
        is_anomaly = bool(prediction == -1)

        if is_anomaly:
            reason = (
                f"Unusual activity detected: "
                f"{int(row['failed_logins'])} failed logins, "
                f"{int(row['unique_usernames'])} unique usernames."
            )

            recommended_action = (
                "Investigate the source IP, review authentication "
                "logs, and verify whether the activity is authorised."
            )

            severity = "HIGH"

        else:
            reason = "Activity falls within the model's learned baseline."

            recommended_action = (
                "Continue monitoring for unusual authentication patterns."
            )

            severity = "LOW"

        results.append({
            "source_ip": source_ip,
            "failed_logins": int(row["failed_logins"]),
            "successful_logins": int(row["successful_logins"]),
            "unique_usernames": int(row["unique_usernames"]),
            "unique_event_types": int(row["unique_event_types"]),
            "anomaly": is_anomaly,
            "anomaly_score": float(score),
            "anomaly_status": (
                "Anomaly" if is_anomaly else "Normal"
            ),
            "severity": severity,
            "reason": reason,
            "recommended_action": recommended_action,
        })

    return results


def generate_investigation_report(incident):
    """Generate a structured investigation report for an anomaly."""

    if not incident.get("anomaly"):
        raise ValueError(
            "Investigation reports can only be generated for anomalies."
        )

    source_ip = incident.get("source_ip", "Unknown")
    failed_logins = incident.get("failed_logins", 0)
    successful_logins = incident.get("successful_logins", 0)
    unique_usernames = incident.get("unique_usernames", 0)
    anomaly_score = incident.get("anomaly_score", 0)

    return {
        "incident_summary": (
            f"Unusual authentication activity detected from "
            f"source IP {source_ip}."
        ),

        "source_ip": source_ip,

        "severity": incident.get("severity", "UNKNOWN"),

        "evidence": [
            f"Failed login attempts: {failed_logins}",
            f"Successful login attempts: {successful_logins}",
            f"Unique usernames involved: {unique_usernames}",
            f"Isolation Forest anomaly score: {anomaly_score:.4f}",
            incident.get("reason", "No additional explanation available."),
        ],

        "potential_impact": (
            "The activity could indicate attempted credential abuse "
            "or unusual authentication behaviour. Further investigation "
            "is required to establish its significance."
        ),

        "investigation_steps": [
            "Review authentication logs associated with the source IP.",
            "Identify the accounts involved in the activity.",
            "Check whether the activity was authorised.",
            "Look for related suspicious events.",
            "Review the affected accounts for signs of compromise.",
        ],

        "recommended_actions": [
            "Investigate the source IP address.",
            "Verify the legitimacy of the authentication attempts.",
            "Consider temporary containment if malicious activity is confirmed.",
            "Continue monitoring for repeated suspicious behaviour.",
        ],
    }
