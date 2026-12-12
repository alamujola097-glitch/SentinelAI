import streamlit as st
import pandas as pd
from datetime import datetime, timedelta

from src.detector import detect_brute_force
from src.event_collector import collect_failed_logons
from src.database import (
    initialize_database,
    save_alerts,
    get_alerts,
    save_anomaly_incidents,
    get_anomaly_incidents,
)
from src.anomaly_detector import train_anomaly_detector, detect_anomalies

st.set_page_config(
    page_title="SentinelAI",
    page_icon="🛡️",
    layout="wide",
)

initialize_database()


st.title("🛡️ SentinelAI")
st.subheader("AI-Powered Security Monitoring Dashboard")

st.markdown(
    "Monitor Windows security events and identify "
    "suspicious login activity."
)
st.divider()

st.header("Windows Security Monitoring")

if st.button("Collect Security Events"):
    try:
        events = collect_failed_logons()

        st.success(
            f"Successfully collected {len(events)} events."
        )

        alerts = detect_brute_force(events)

        st.subheader("Threat Detection Results")

        save_alerts(alerts)

        if alerts:
            st.error(
                f"Detected {len(alerts)} potential threat(s)."
            )

            st.dataframe(alerts, use_container_width=True)

        else:
            st.info("No brute-force activity detected.")

    except Exception as error:
        st.error(f"Event collection failed: {error}")

        st.divider()

st.header("Brute-Force Attack Simulation")

if st.button("Run Simulated Attack"):
    now = datetime.now()

    simulated_events = [
        {
            "event_type": "failed_login",
            "source_ip": "192.0.2.10",
            "timestamp": (
                now - timedelta(minutes=1)
            ).isoformat()
        }
        for _ in range(5)
    ]

    simulated_alerts = detect_brute_force(
        simulated_events,
        now=now
    )

    save_alerts(simulated_alerts)

    if simulated_alerts:
        st.error("SIMULATED BRUTE-FORCE ATTACK DETECTED")
        st.dataframe(
            simulated_alerts,
            use_container_width=True
        )
    else:
        st.warning("No threat detected in simulation.")

st.divider()

st.header("Saved Security Alert History")

saved_alerts = get_alerts()

if saved_alerts:
    st.dataframe(
        saved_alerts,
        use_container_width=True
    )
else:
    st.info("No saved security alerts yet.")

total_alerts = len(saved_alerts)

high_severity_alerts = sum(
    1 for alert in saved_alerts
    if alert["severity"] == "HIGH"
)

unique_source_ips = len({
    alert["source_ip"]
    for alert in saved_alerts
})

col1, col2, col3 = st.columns(3)

col1.metric("Total Alerts", total_alerts)

col2.metric("High Severity", high_severity_alerts)

col3.metric("Unique Source IPs", unique_source_ips)


st.divider()


st.header("AI Anomaly Detection")

if "anomaly_results" not in st.session_state:
    st.session_state.anomaly_results = []

simulation_mode = st.checkbox(
    "Use simulated security events for testing"
)

if st.button("Run AI Anomaly Detection"):

    try:
        if simulation_mode:

            # Build a baseline of ordinary security activity.
            training_events = []

            for i in range(30):

                source_ip = f"192.168.1.{i + 1}"

                for j in range(i % 4 + 1):
                    training_events.append({
                        "event_type": "successful_login",
                        "source_ip": source_ip,
                        "username": f"user{i}_{j}",
                        "event_id": 4624,
                    })

                for j in range(i % 3):
                    training_events.append({
                        "event_type": "failed_login",
                        "source_ip": source_ip,
                        "username": f"user{i}_{j}",
                        "event_id": 4625,
                    })

            # New activity to be evaluated by the model.
            detection_events = [
                {
                    "event_type": "successful_login",
                    "source_ip": "192.168.1.60",
                    "username": "user1",
                    "event_id": 4624,
                }
            ]

            detection_events.extend([
                {
                    "event_type": "failed_login",
                    "source_ip": "192.168.1.50",
                    "username": f"admin{i}",
                    "event_id": 4625,
                }
                for i in range(8)
            ])

            model = train_anomaly_detector(training_events)

            st.session_state.anomaly_results = detect_anomalies(
                model,
                detection_events
            )
            save_anomaly_incidents(
                st.session_state.anomaly_results
)
        else:
            st.session_state.anomaly_results = []

            st.warning(
                "Real Windows event collection is not yet "
                "configured with a separate training baseline."
            )

    except Exception as error:
        st.error(f"AI detection failed: {error}")


# SOC Incident Overview
results = st.session_state.anomaly_results

if results:

    total_anomalies = sum(
        1 for result in results
        if result["anomaly"]
    )

    high_severity = sum(
        1 for result in results
        if result["severity"] == "HIGH"
    )

    normal_activity = sum(
        1 for result in results
        if not result["anomaly"]
    )

    suspicious_ips = [
        result for result in results
        if result["anomaly"]
    ]

    most_suspicious = max(
        suspicious_ips,
        key=lambda result: result["failed_logins"],
        default=None
    )

    st.subheader("SOC Incident Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Anomalies",
        total_anomalies
    )

    col2.metric(
        "High Severity Incidents",
        high_severity
    )

    col3.metric(
        "Normal Activity",
        normal_activity
    )

    col4.metric(
        "Most Suspicious IP",
        most_suspicious["source_ip"]
        if most_suspicious else "None"
    )

    st.divider()

    st.subheader("Anomaly Detection Results")

    st.dataframe(
        results,
        use_container_width=True
    )

    st.subheader("Priority Incidents")

    if suspicious_ips:
        st.dataframe(
            suspicious_ips,
            use_container_width=True
        )
    else:
        st.info("No anomalous activity detected.")


# Persistent AI Incident History
st.divider()
st.header("Persistent AI Incident History")

saved_incidents = get_anomaly_incidents()

if saved_incidents:
    st.metric(
        "Total Recorded AI Incidents",
        len(saved_incidents)
    )

    st.dataframe(
        saved_incidents,
        use_container_width=True
    )
else:
    st.info("No AI anomaly incidents have been recorded yet.") 
  
  
    # AI Incident Trend Analysis
st.divider()
st.header("AI Incident Trend Analysis")

if saved_incidents:

    incident_df = pd.DataFrame(saved_incidents)

    incident_df["timestamp"] = pd.to_datetime(
        incident_df["timestamp"]
    )

    incident_df["date"] = (
        incident_df["timestamp"].dt.date
    )

    daily_incidents = (
        incident_df.groupby("date")
        .size()
        .reset_index(name="incident_count")
    )

    daily_incidents = daily_incidents.set_index("date")

    st.subheader("Daily AI Incident Trend")

    st.line_chart(
        daily_incidents["incident_count"]
    )

else:
    st.info(
        "Run AI anomaly detection to generate incident trend data."
    )