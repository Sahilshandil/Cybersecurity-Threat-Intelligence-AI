
import sqlite3
import json
from pathlib import Path
from contextlib import closing

# DATABASE PATH
DB_PATH = Path(__file__).resolve().parent.parent / "threat_intelligence.db"


def get_connection():
    """Create a database connection."""
    return sqlite3.connect(DB_PATH, timeout=10)


def initialize_db():
    """Create the analysis history table if it does not exist."""

    with closing(get_connection()) as connection:
        with connection:

            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS analysis_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    threat_report TEXT NOT NULL,
                    risk_score INTEGER,
                    severity TEXT,
                    iocs TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)


def save_analysis(threat_report, risk_score, severity, iocs):
    """Save threat analysis results into the database."""

    if not isinstance(iocs, dict):
        raise ValueError("IOCs must be provided as a dictionary.")

    iocs_json = json.dumps(iocs)

    with closing(get_connection()) as connection:
        with connection:

            cursor = connection.cursor()

            cursor.execute("""
                INSERT INTO analysis_history
                (threat_report, risk_score, severity, iocs)
                VALUES (?, ?, ?, ?)
            """, (
                threat_report,
                risk_score,
                severity,
                iocs_json
            ))


def get_history():
    """Retrieve all previous threat analysis records."""

    with closing(get_connection()) as connection:

        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, threat_report, risk_score, severity, created_at
            FROM analysis_history
            ORDER BY id DESC
        """)

        records = cursor.fetchall()

    return records
