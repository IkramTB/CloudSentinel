"""Migration additive v3. Une base existante exige une commande explicite."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3


SECURITY_VERSION = 3


def migrate_security_schema(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError("La base à migrer doit exister.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        )}
        if version == SECURITY_VERSION:
            if not {"security_users", "security_sessions", "security_audit"} <= tables:
                raise ValueError("Schéma v3 incomplet.")
            return
        if version != 2 or not {
            "detections", "detection_events", "pending_correlation_events",
            "ingestion_events", "ingestion_checkpoint", "wazuh_ingestion_scan",
            "wazuh_event_identity",
        } <= tables:
            raise ValueError("Schéma SQLite v2 complet requis.")
        connection.execute("""
            CREATE TABLE security_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'observer')),
                active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_login_at INTEGER
            )
        """)
        connection.execute("""
            CREATE TABLE security_sessions (
                digest TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES security_users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            )
        """)
        connection.execute("CREATE INDEX security_sessions_user ON security_sessions(user_id)")
        connection.execute("CREATE INDEX security_sessions_expires ON security_sessions(expires_at)")
        connection.execute("""
            CREATE TABLE security_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                request_id TEXT NOT NULL,
                actor_id INTEGER REFERENCES security_users(id),
                target_id INTEGER REFERENCES security_users(id),
                event TEXT NOT NULL,
                status INTEGER NOT NULL
            )
        """)
        connection.execute("CREATE INDEX security_audit_at ON security_audit(at)")
        connection.execute(
            "CREATE INDEX security_audit_event ON security_audit(event, id)"
        )
        connection.execute("PRAGMA user_version = 3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migration SQLite additive v3.")
    parser.add_argument("--database", type=Path, required=True)
    migrate_security_schema(parser.parse_args().database)
