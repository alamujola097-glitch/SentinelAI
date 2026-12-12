import sqlite3
from datetime import datetime
from pathlib import Path


DATABASE_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "sentinelai.db"
)


def initialize_database():
    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        
        connection.execute("""
            CREATE TABLE IF NOT EXISTS anomaly_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                failed_logins INTEGER NOT NULL,
                successful_logins INTEGER NOT NULL,
                unique_usernames INTEGER NOT NULL,
                anomaly_score REAL NOT NULL,
                severity TEXT NOT NULL,
                reason TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        connection.commit()

def save_alerts(alerts):
    if not alerts:
        return

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.executemany(
            """
            INSERT INTO alerts (
                alert_type,
                source_ip,
                failed_attempts,
                severity,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    alert["alert_type"],
                    alert["source_ip"],
                    alert["failed_attempts"],
                    alert["severity"],
                    alert["timestamp"],
                )
                for alert in alerts
            ]
        )

        connection.commit()      


def get_alerts():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM alerts
            ORDER BY id DESC
            """
        ).fetchall()

    return [dict(row) for row in rows]


def save_anomaly_incidents(results):
    """Save detected anomalies to the incident history."""

    incidents = [
        result for result in results
        if result["anomaly"]
    ]

    if not incidents:
        return

    timestamp = datetime.now().astimezone().isoformat()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.executemany(
            """
            INSERT INTO anomaly_incidents (
                source_ip,
                failed_logins,
                successful_logins,
                unique_usernames,
                anomaly_score,
                severity,
                reason,
                recommended_action,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    incident["source_ip"],
                    incident["failed_logins"],
                    incident["successful_logins"],
                    incident["unique_usernames"],
                    incident["anomaly_score"],
                    incident["severity"],
                    incident["reason"],
                    incident["recommended_action"],
                    timestamp,
                )
                for incident in incidents
            ]
        )

        connection.commit()


def get_anomaly_incidents():
    """Retrieve saved AI anomaly incidents, newest first."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM anomaly_incidents
            ORDER BY id DESC
            """
        ).fetchall()

    return [dict(row) for row in rows]