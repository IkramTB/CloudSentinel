"""Migration additive v4, réservée aux bases explicitement sélectionnées."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3


def migrate_cloud_schema(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError("La base indiquée doit exister.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 4:
            return
        if version != 3:
            raise ValueError("Schéma SQLite v3 requis.")
        connection.execute("""
            CREATE TABLE cloud_runs (
                id INTEGER PRIMARY KEY, source TEXT NOT NULL, scope TEXT NOT NULL,
                observed_at TEXT NOT NULL, status TEXT NOT NULL
                    CHECK(status IN ('ok','partial','error')),
                counts_json TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE cloud_assets (
                id TEXT PRIMARY KEY, source TEXT NOT NULL, scope TEXT NOT NULL,
                resource_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL,
                service TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
                discovered_at TEXT NOT NULL, observed_at TEXT NOT NULL,
                status TEXT NOT NULL, payload_json TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE cloud_asset_observations (
                run_id INTEGER NOT NULL REFERENCES cloud_runs(id),
                asset_id TEXT NOT NULL REFERENCES cloud_assets(id),
                observed_at TEXT NOT NULL, payload_json TEXT NOT NULL,
                PRIMARY KEY(run_id, asset_id)
            )
        """)
        connection.execute("""
            CREATE TABLE cloud_findings (
                id TEXT PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES cloud_runs(id),
                source TEXT NOT NULL, scope TEXT NOT NULL, control TEXT NOT NULL,
                account_id TEXT NOT NULL, region TEXT NOT NULL, service TEXT NOT NULL,
                resource_id TEXT NOT NULL, observed_at TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PASS','FAIL','ERROR','UNKNOWN','NOT_APPLICABLE')),
                severity TEXT NOT NULL, payload_json TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE cloud_events (
                id TEXT PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES cloud_runs(id),
                source TEXT NOT NULL, scope TEXT NOT NULL, account_id TEXT NOT NULL,
                region TEXT NOT NULL, service TEXT NOT NULL, principal_id TEXT,
                resource_id TEXT, event_type TEXT NOT NULL, outcome TEXT NOT NULL,
                event_at TEXT NOT NULL, ingested_at TEXT NOT NULL, payload_json TEXT NOT NULL
            )
        """)
        connection.execute("CREATE INDEX cloud_events_subject ON cloud_events(scope, principal_id, event_at)")
        connection.execute("CREATE INDEX cloud_findings_target ON cloud_findings(scope, resource_id, observed_at)")
        connection.execute("CREATE INDEX cloud_assets_lookup ON cloud_assets(scope, service, resource_id)")
        connection.execute("CREATE INDEX cloud_runs_lookup ON cloud_runs(source, id DESC)")
        connection.execute("PRAGMA user_version = 4")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migration SQLite additive v4.")
    parser.add_argument("--database", type=Path, required=True)
    migrate_cloud_schema(parser.parse_args().database)
