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
