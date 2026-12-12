"""Migration additive du workflow d'incident."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3


DDL = (
    """CREATE TABLE incidents (
       id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
       severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
       status TEXT NOT NULL CHECK(status IN ('OPEN','TRIAGED','IN_PROGRESS','CONTAINED','RESOLVED','CLOSED','FALSE_POSITIVE')),
       created_by INTEGER NOT NULL REFERENCES security_users(id),
       assigned_to INTEGER REFERENCES security_users(id), created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL, resolved_at TEXT, closed_at TEXT, conclusion TEXT,
       version INTEGER NOT NULL CHECK(version>=1), request_key TEXT, creation_json TEXT NOT NULL,
       UNIQUE(created_by,request_key))""",
    """CREATE TABLE incident_detections (
       incident_id TEXT NOT NULL REFERENCES incidents(id),
       detection_id INTEGER NOT NULL REFERENCES detections(id) ON DELETE RESTRICT,
       PRIMARY KEY(incident_id,detection_id))""",
    """CREATE TABLE incident_cloud_assessments (
       incident_id TEXT NOT NULL REFERENCES incidents(id),
       event_id TEXT NOT NULL REFERENCES cloud_assessments(event_id) ON DELETE RESTRICT,
       PRIMARY KEY(incident_id,event_id))""",
    """CREATE TABLE incident_notes (
       id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id),
       actor_id INTEGER NOT NULL REFERENCES security_users(id), at TEXT NOT NULL,
       kind TEXT NOT NULL, content TEXT NOT NULL)""",
    """CREATE TABLE incident_timeline (
       id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id),
       actor_id INTEGER NOT NULL REFERENCES security_users(id), at TEXT NOT NULL,
       kind TEXT NOT NULL, payload TEXT NOT NULL, request_id TEXT NOT NULL)""",
    """CREATE TABLE response_approvals (
       id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id),
       playbook TEXT NOT NULL, playbook_version INTEGER NOT NULL,
       requested_by INTEGER NOT NULL REFERENCES security_users(id),
       decided_by INTEGER REFERENCES security_users(id), decision_at TEXT, decision_reason TEXT,
       requested_at TEXT NOT NULL, expires_at TEXT NOT NULL, incident_version INTEGER NOT NULL,
       proposal TEXT NOT NULL,
       status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','REJECTED','SIMULATED','EXPIRED','CANCELLED')),
       UNIQUE(incident_id,playbook,playbook_version,incident_version))""",
    """CREATE TABLE playbook_runs (
       id TEXT PRIMARY KEY, approval_id TEXT NOT NULL UNIQUE REFERENCES response_approvals(id),
       actor_id INTEGER NOT NULL REFERENCES security_users(id), at TEXT NOT NULL, result TEXT NOT NULL)""",
    "CREATE INDEX incident_assignee ON incidents(assigned_to,status,updated_at)",
    "CREATE INDEX incident_detection_reference ON incident_detections(detection_id)",
    "CREATE INDEX incident_assessment_reference ON incident_cloud_assessments(event_id)",
    "CREATE INDEX incident_timeline_order ON incident_timeline(incident_id,id DESC)",
    "CREATE INDEX incident_note_order ON incident_notes(incident_id,id DESC)",
    "CREATE INDEX response_incident ON response_approvals(incident_id,requested_at)",
)


def migrate(path: Path):
    if not path.is_file():
        raise FileNotFoundError("Base existante requise.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 6:
            return
        if version != 5:
            raise ValueError("Schéma v5 requis.")
        for statement in DDL:
            connection.execute(statement)
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Clés étrangères invalides.")
        connection.execute("PRAGMA user_version=6")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    migrate(parser.parse_args().database)
