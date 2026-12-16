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
    update_incident_status,
    get_incident_status_updated_at,
    get_incident_status,
    add_incident_note,
    get_incident_notes,
    get_incident_response_at,
    get_incident_status_history,
)
from src.anomaly_detector import (
    train_anomaly_detector,
    detect_anomalies,
    generate_investigation_report,
)
from src.ai_analyzer import generate_ai_investigation_report
from src.config import (
    SLA_RESPONSE_TARGETS,
    SLA_WARNING_THRESHOLD,
)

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

# AI-Powered Incident Investigation
st.divider()
st.header("AI-Powered Incident Investigation")

investigation_candidates = [
    result for result in results
    if result["anomaly"]
]

if investigation_candidates:

    selected_ip = st.selectbox(
        "Select an incident to investigate",
        options=[
            incident["source_ip"]
            for incident in investigation_candidates
        ],
        key="investigation_ip",
    )

    selected_incident = next(
        incident for incident in investigation_candidates
        if incident["source_ip"] == selected_ip
    )

    if st.button("Generate Investigation Report"):

        try:
            ai_report = generate_ai_investigation_report(
                selected_incident
            )

            st.session_state.investigation_report = ai_report
            st.session_state.investigation_report_type = "AI"

        
        except Exception as error:
            print(
                f"Groq AI Error: {type(error).__name__}: {error}"
            )

            st.warning(
                "Groq AI analysis was unavailable. "
                "Displaying the rule-based investigation report instead."
            )

            fallback_report = generate_investigation_report(
                selected_incident
            )

            st.session_state.investigation_report = fallback_report
            st.session_state.investigation_report_type = "Rule-based"


        st.session_state.investigation_report_ip = selected_ip

    if (
        st.session_state.get("investigation_report")
        and st.session_state.get("investigation_report_ip") == selected_ip
    ):

        report = st.session_state.investigation_report

        if st.session_state.get("investigation_report_type") == "AI":

            st.success("Groq AI Investigation Report")
            st.markdown(report)

        else:

            st.info("Rule-Based Investigation Report")

            st.subheader("Incident Summary")
            st.write(report["incident_summary"])

            st.write("Source IP:", report["source_ip"])
            st.write("Severity:", report["severity"])

            st.subheader("Evidence")
            for item in report["evidence"]:
                st.write(f"- {item}")

            st.subheader("Investigation Steps")
            for step in report["investigation_steps"]:
                st.write(f"- {step}")

            st.subheader("Recommended Actions")
            for action in report["recommended_actions"]:
                st.write(f"- {action}")

else:
    st.info(
        "No anomalous incidents are currently available for investigation."
    )



# Persistent AI Incident History
st.divider()
st.header("Persistent AI Incident History")

saved_incidents = get_anomaly_incidents()

# SOC Incident Priority Queue

severity_priority = {
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

priority_queue = sorted(
    saved_incidents,
    key=lambda incident: (
        severity_priority.get(
            incident["severity"].upper(), 4
        ),
        -incident["id"],
    )
)

st.divider()
st.header("SOC Incident Priority Queue")

within_target_count = 0
approaching_deadline_count = 0
overdue_count = 0
response_recorded_count = 0
no_target_count = 0

# Incident Response Time Analytics
recorded_response_times = []

if priority_queue:

    for incident in priority_queue:

        incident_id = incident["id"]

        status = get_incident_status(incident_id)

        status_updated_at = get_incident_status_updated_at(
            incident_id
        )

        status_time = datetime.fromisoformat(
            status_updated_at
        )

        time_in_status = (
            datetime.now().astimezone()
            - status_time.astimezone()
        )

        status_age_hours = (
            time_in_status.total_seconds() / 3600
        )

                # SLA Monitoring
        if status == "Open":

            sla_target_hours = SLA_RESPONSE_TARGETS.get(
                incident["severity"].upper()
            )

            if sla_target_hours is None:
                sla_status = "NO TARGET CONFIGURED"

            elif status_age_hours >= sla_target_hours:
                sla_status = "OVERDUE"

            elif (
                status_age_hours / sla_target_hours
                >= SLA_WARNING_THRESHOLD
            ):
                sla_status = "APPROACHING DEADLINE"

            else:
                sla_status = "WITHIN TARGET"

        else:
            sla_status = "INITIAL RESPONSE RECORDED"

        # Update SLA performance counters
        if sla_status == "WITHIN TARGET":
            within_target_count += 1

        elif sla_status == "APPROACHING DEADLINE":
            approaching_deadline_count += 1

        elif sla_status == "OVERDUE":
            overdue_count += 1

        elif sla_status == "INITIAL RESPONSE RECORDED":
            response_recorded_count += 1

        elif sla_status == "NO TARGET CONFIGURED":
            no_target_count += 1

                    # Calculate SLA breach duration
        sla_breach_hours = 0

        if sla_status == "OVERDUE":
            sla_breach_hours = (
                status_age_hours - sla_target_hours
            )

        incident_time = datetime.fromisoformat(
            incident["timestamp"]
        )

        incident_age = (
            datetime.now().astimezone()
            - incident_time.astimezone()
        )

        age_hours = incident_age.total_seconds() / 3600

            # Calculate actual incident response time
        response_at = get_incident_response_at(incident_id)

        if response_at:
            response_time = datetime.fromisoformat(
                response_at
            )

            response_duration = (
                response_time.astimezone()
                - incident_time.astimezone()
            )

            response_hours = (
                response_duration.total_seconds() / 3600
            )

        else:
            response_hours = None  

        if response_hours is not None:
            recorded_response_times.append(response_hours)

        st.write(f"### Incident #{incident_id}")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric(
                "Severity",
                incident["severity"]
            )

        with col2:
            st.metric(
                "Failed Logins",
                incident["failed_logins"]
            )

        with col3:
            st.metric(
                "Workflow Status",
                status
            )

        st.write("**Source IP:**", incident["source_ip"])

        st.write(
            "**Incident Age:**",
            f"{age_hours:.2f} hours"
        )

        st.write(
            "**Initial Response Time:**",
            f"{response_hours:.2f} hours"
            if response_hours is not None
            else "No response recorded"
        )

        st.write(
            "**Time in Current Status:**",
            f"{status_age_hours:.2f} hours"
        )
        st.write(
            "**SLA Response Target:**",
            f"{sla_target_hours} hours"
            if status == "Open" and sla_target_hours is not None
            else "Not applicable"
        )

        st.write(
            "**SLA Status:**",
            sla_status
        )

        if sla_status == "OVERDUE":
            st.error(
                f"SLA breached by {sla_breach_hours:.2f} hours"
            )

        st.write("**Reason:**", incident["reason"])

        st.divider()

else:
    st.info("No incidents available in the priority queue.")

# Average Incident Response Time Analytics

st.divider()
st.header("Average Incident Response Time")

if recorded_response_times:

    average_response_time = (
        sum(recorded_response_times)
        / len(recorded_response_times)
    )

    fastest_response_time = min(recorded_response_times)
    slowest_response_time = max(recorded_response_times)

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Incidents with Recorded Responses",
            len(recorded_response_times)
        )

    with col2:
        st.metric(
            "Average Response Time",
            f"{average_response_time:.2f} hours"
        )

    with col3:
        st.metric(
            "Fastest Response",
            f"{fastest_response_time:.2f} hours"
        )

    with col4:
        st.metric(
            "Slowest Response",
            f"{slowest_response_time:.2f} hours"
        )

else:
    st.info("No incident response times have been recorded yet.")

# SLA Performance Overview
st.divider()
st.header("SLA Performance Overview")

st.write("Summary of incident response performance.")

# SLA Performance Percentages

sla_eligible_incidents = (
    within_target_count
    + approaching_deadline_count
    + overdue_count
)

if sla_eligible_incidents > 0:

    sla_compliance_rate = (
        (within_target_count + approaching_deadline_count)
        / sla_eligible_incidents
    ) * 100

    sla_breach_rate = (
        overdue_count / sla_eligible_incidents
    ) * 100

else:
    sla_compliance_rate = 0
    sla_breach_rate = 0

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        "Within Target",
        within_target_count
    )

with col2:
    st.metric(
        "Approaching Deadline",
        approaching_deadline_count
    )

with col3:
    st.metric(
        "Overdue",
        overdue_count
    )

col4, col5 = st.columns(2)

with col4:
    st.metric(
        "Initial Response Recorded",
        response_recorded_count
    )

with col5:
    st.metric(
        "No Target Configured",
        no_target_count
    )

    # SLA Compliance and Breach Rates

st.subheader("SLA Compliance Performance")

col6, col7 = st.columns(2)

with col6:
    st.metric(
        "SLA Compliance Rate",
        f"{sla_compliance_rate:.2f}%"
    )

with col7:
    st.metric(
        "SLA Breach Rate",
        f"{sla_breach_rate:.2f}%"
    )


# SLA Performance Distribution Chart
st.subheader("SLA Status Distribution")

sla_chart_data = pd.DataFrame({
    "SLA Status": [
        "Within Target",
        "Approaching Deadline",
        "Overdue",
        "Initial Response Recorded",
        "No Target Configured",
    ],
    "Incidents": [
        within_target_count,
        approaching_deadline_count,
        overdue_count,
        response_recorded_count,
        no_target_count,
    ],
})

st.bar_chart(
    sla_chart_data.set_index("SLA Status")
)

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


# Incident Management
st.divider()
st.header("SOC Incident Management")

if saved_incidents:

    selected_incident_id = st.selectbox(
        "Select an incident to manage",
        options=[
            incident["id"]
            for incident in saved_incidents
        ],
        format_func=lambda incident_id: (
            f"Incident #{incident_id}"
        ),
        key="managed_incident_id",
    )

    current_status = get_incident_status(
        selected_incident_id
    )

    st.subheader("Incident Status")

    new_status = st.selectbox(
        "Update incident status",
        options=[
            "Open",
            "In Progress",
            "Resolved",
        ],
        index=[
            "Open",
            "In Progress",
            "Resolved",
        ].index(current_status),
        key=f"incident_status_{selected_incident_id}",
    )

    if st.button("Save Incident Status"):

        update_incident_status(
            selected_incident_id,
            new_status
        )

        st.success("Incident status updated successfully.")

        st.rerun()


            # Analyst Notes
    st.divider()
    st.subheader("Analyst Notes")

    analyst_note = st.text_area(
        "Enter your investigation notes",
        key=f"analyst_note_{selected_incident_id}",
    )

    if st.button("Save Analyst Note"):

        if analyst_note.strip():

            add_incident_note(
                selected_incident_id,
                analyst_note
            )

            st.success("Analyst note saved successfully.")

            st.rerun()

        else:
            st.warning("Please enter a note before saving.")

    existing_notes = get_incident_notes(
        selected_incident_id
    )

    if existing_notes:

        st.write("Previous Analyst Notes")

        for note in existing_notes:

            st.write(
                f"**{note['created_at']}**"
            )

            st.write(note["note"])

            st.divider()

    else:
        st.info("No analyst notes recorded for this incident yet.")

    # Incident Status History
    st.divider()
    st.subheader("Incident Status History")

    status_history = get_incident_status_history(
        selected_incident_id
    )

    if status_history:

        for entry in status_history:

            old_status = (
                entry["old_status"]
                if entry["old_status"]
                else "New Incident"
            )

            st.write(
                f"**{old_status} → {entry['new_status']}**"
            )

            st.caption(entry["changed_at"])

    else:
        st.info(
            "No status changes have been recorded for this incident yet."
        )
  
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


# Incident Severity Analysis
st.divider()
st.header("Incident Severity Analysis")

if saved_incidents:

    incident_df = pd.DataFrame(saved_incidents)

    severity_counts = (
        incident_df["severity"]
        .value_counts()
    )

    high_count = int(
        severity_counts.get("HIGH", 0)
    )

    medium_count = int(
        severity_counts.get("MEDIUM", 0)
    )

    low_count = int(
        severity_counts.get("LOW", 0)
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("High Severity", high_count)
    col2.metric("Medium Severity", medium_count)
    col3.metric("Low Severity", low_count)

    st.subheader("Severity Distribution")

    st.bar_chart(severity_counts)

    st.subheader("Most Frequently Flagged IP Addresses")

    ip_counts = (
        incident_df.groupby("source_ip")
        .size()
        .reset_index(name="incident_count")
        .sort_values(
            by="incident_count",
            ascending=False
        )
    )

    st.dataframe(
        ip_counts,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("High Priority Incidents")

    high_priority = incident_df[
        incident_df["severity"] == "HIGH"
    ]

    if not high_priority.empty:
        st.dataframe(
            high_priority,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No high-severity incidents recorded.")

else:
    st.info(
        "Run AI anomaly detection to generate severity analysis."
    )