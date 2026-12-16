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
    
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_workflow (
                incident_id INTEGER PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'Open',
                updated_at TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES anomaly_incidents(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES anomaly_incidents(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                changed_at TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES anomaly_incidents(id)
            )
        """)

            # Add first response timestamp if it does not exist
        workflow_columns = [
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(incident_workflow)"
            ).fetchall()
        ]

        if "response_at" not in workflow_columns:
            connection.execute(
                """
                ALTER TABLE incident_workflow
                ADD COLUMN response_at TEXT
                """
            )    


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



def update_incident_status(incident_id, new_status):
    """Update an incident status and record its history."""

    allowed_statuses = [
        "Open",
        "In Progress",
        "Resolved",
    ]

    if new_status not in allowed_statuses:
        raise ValueError("Invalid incident status.")

    timestamp = datetime.now().astimezone().isoformat()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("PRAGMA foreign_keys = ON")

        incident = connection.execute(
            """
            SELECT status
            FROM incident_workflow
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if incident is None:
            connection.execute(
                """
                INSERT INTO incident_workflow (
                    incident_id,
                    status,
                    updated_at,
                    response_at
                )
                VALUES (?, ?, ?, ?)
                """,
                              (
                    incident_id,
                    new_status,
                    timestamp,
                    timestamp if new_status in ["In Progress", "Resolved"] else None,
                )
            )

            old_status = None

        else:
            old_status = incident[0]

            if old_status == new_status:
                return

            connection.execute(
                """
                UPDATE incident_workflow
                SET status = ?,
                    updated_at = ?,
                    response_at = COALESCE(response_at, ?)
                WHERE incident_id = ?
                """,
                (
                    new_status,
                    timestamp,
                    timestamp if new_status in ["In Progress", "Resolved"] else None,
                    incident_id,
                )
            )

        connection.execute(
            """
            INSERT INTO incident_status_history (
                incident_id,
                old_status,
                new_status,
                changed_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                incident_id,
                old_status,
                new_status,
                timestamp,
            )
        )

        connection.commit()



def get_incident_status(incident_id):
    """Retrieve the current status of an incident."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            """
            SELECT status
            FROM incident_workflow
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

    if row is None:
        return "Open"

    return row[0]


def get_incident_status_updated_at(incident_id):
    """Retrieve when an incident entered its current status."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            """
            SELECT updated_at
            FROM incident_workflow
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if row is not None:
            return row[0]

        row = connection.execute(
            """
            SELECT timestamp
            FROM anomaly_incidents
            WHERE id = ?
            """,
            (incident_id,)
        ).fetchone()

    if row is None:
        return None

    return row[0]

def get_incident_response_at(incident_id):
    """Retrieve the first analyst response timestamp."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            """
            SELECT response_at
            FROM incident_workflow
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

    if row is None:
        return None

    return row[0]


def add_incident_note(incident_id, note):
    """Save an analyst note against an incident."""

    note = note.strip()

    if not note:
        raise ValueError("Incident note cannot be empty.")

    timestamp = datetime.now().astimezone().isoformat()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("PRAGMA foreign_keys = ON")

        connection.execute(
            """
            INSERT INTO incident_notes (
                incident_id,
                note,
                created_at
            )
            VALUES (?, ?, ?)
            """,
            (
                incident_id,
                note,
                timestamp,
            )
        )

        connection.commit()



def get_incident_notes(incident_id):
    """Retrieve all analyst notes for an incident."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM incident_notes
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (incident_id,)
        ).fetchall()

    return [dict(row) for row in rows]



def get_incident_status_history(incident_id):
    """Retrieve the status change history of an incident."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM incident_status_history
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (incident_id,)
        ).fetchall()

    return [dict(row) for row in rows]

