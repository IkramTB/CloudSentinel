"""Migration additive v5 pour l'analyse Cloud avancée."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3


def migrate_advanced_schema(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError("La base indiquée doit exister.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 5:
            return
        if version != 4:
            raise ValueError("Schéma SQLite v4 requis.")
        connection.execute("""
            CREATE TABLE cloud_identity_bindings (
                scope TEXT NOT NULL, principal TEXT NOT NULL, agent TEXT NOT NULL,
                username TEXT NOT NULL, verified_at TEXT NOT NULL, actor_id INTEGER NOT NULL,
                PRIMARY KEY(scope, principal)
            )
        """)
        connection.execute("""
            CREATE TABLE cloud_baselines (
                id INTEGER PRIMARY KEY, scope TEXT NOT NULL, principal TEXT NOT NULL,
                reference_end TEXT NOT NULL, created_at TEXT NOT NULL,
                actor_id INTEGER NOT NULL, evidence_json TEXT NOT NULL,
                UNIQUE(scope, principal, reference_end, evidence_json)
            )
        """)
        connection.execute("""
            CREATE INDEX cloud_baseline_subject ON cloud_baselines(scope, principal, id DESC)
        """)
        connection.execute("""
            CREATE TABLE cloud_assessments (
                event_id TEXT PRIMARY KEY REFERENCES cloud_events(id),
                baseline_id INTEGER REFERENCES cloud_baselines(id),
                evaluated_at TEXT NOT NULL, risk_score REAL CHECK(risk_score BETWEEN 0 AND 100),
                detected INTEGER NOT NULL CHECK(detected IN (0, 1)), payload_json TEXT NOT NULL
            )
        """)
        connection.execute("CREATE INDEX cloud_assessments_priority ON cloud_assessments(detected, risk_score DESC)")
        connection.execute("PRAGMA user_version = 5")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migration SQLite additive v5.")
    parser.add_argument("--database", type=Path, required=True)
    migrate_advanced_schema(parser.parse_args().database)
