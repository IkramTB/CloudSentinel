"""Stockage du balayage Indexer, distinct du checkpoint métier."""

import argparse
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from app.services.database import ingestion_transaction


class IngestionNotReady(RuntimeError):
    """Le schéma incrémental doit être installé explicitement."""


class IngestionConflict(RuntimeError):
    """Une autre exécution a validé la page, ou une réservation est active."""


@dataclass(frozen=True)
class Scan:
    revision: int
    lower: str | None
    upper: str
    cursor: list | None


def migrate_ingestion_schema(path: Path) -> None:
    """Applique la migration additive v2 à une base explicitement choisie."""
    if not path.is_file():
        raise FileNotFoundError("La base à migrer doit exister.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 2):
            raise ValueError("Version SQLite incompatible avec la migration v2.")
        required = {"ingestion_checkpoint", "ingestion_events"}
        tables = {name for (name,) in connection.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        )}
        if not required <= tables:
            raise ValueError("Schéma CloudSentinel de référence absent.")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS wazuh_ingestion_scan (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision INTEGER NOT NULL DEFAULT 0,
                completed_upper TEXT,
                active_lower TEXT,
                active_upper TEXT,
                cursor_json TEXT
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS wazuh_event_identity (
                source_event_id TEXT PRIMARY KEY,
                index_name TEXT NOT NULL,
                FOREIGN KEY (source_event_id)
                    REFERENCES ingestion_events(source_event_id) ON DELETE CASCADE
            )
        """)
        connection.execute("INSERT OR IGNORE INTO wazuh_ingestion_scan (id) VALUES (1)")
        connection.execute("PRAGMA user_version = 2")


def open_scan(now: datetime, overlap_seconds: int) -> Scan:
    """Ouvre ou reprend un balayage avec une borne supérieure stable."""
    with ingestion_transaction() as connection:
        if connection.execute("PRAGMA user_version").fetchone()[0] not in (2, 3, 4, 5, 6, 7):
            raise IngestionNotReady("Migration SQLite v2 requise.")
        row = connection.execute(
            "SELECT * FROM wazuh_ingestion_scan WHERE id = 1"
        ).fetchone()
        if row["active_upper"]:
            return Scan(
                row["revision"], row["active_lower"], row["active_upper"],
                json.loads(row["cursor_json"]) if row["cursor_json"] else None,
            )

        previous = row["completed_upper"]
        lower = None
        if previous:
            lower = (datetime.fromisoformat(previous) - timedelta(
                seconds=overlap_seconds
            )).isoformat(timespec="microseconds")
        upper = max(now.isoformat(timespec="microseconds"), previous or "")
        revision = row["revision"] + 1
        connection.execute("""
            UPDATE wazuh_ingestion_scan
            SET active_upper = ?, active_lower = ?, revision = ?
            WHERE id = 1
        """, (upper, lower, revision))
        return Scan(revision, lower, upper, None)


def verify_scan(connection: sqlite3.Connection, scan: Scan) -> None:
    current = connection.execute(
        "SELECT revision FROM wazuh_ingestion_scan WHERE id = 1"
    ).fetchone()[0]
    if current != scan.revision:
        raise IngestionConflict("Le curseur a changé pendant la collecte.")


def bind_source(connection: sqlite3.Connection, source_id: str, index: str) -> None:
    """Préserve les identifiants métier existants et détecte un conflit inter-index."""
    connection.execute("""
        INSERT OR IGNORE INTO wazuh_event_identity (source_event_id, index_name)
        VALUES (?, ?)
    """, (source_id, index))
    owner = connection.execute("""
        SELECT index_name FROM wazuh_event_identity WHERE source_event_id = ?
    """, (source_id,)).fetchone()[0]
    if owner != index:
        raise IngestionConflict("Identifiant Wazuh partagé par plusieurs index.")


def advance_scan(
    connection: sqlite3.Connection, scan: Scan, cursor: list | None, finished: bool
) -> Scan:
    """Enregistre le curseur uniquement dans la transaction de la page."""
    if finished:
        connection.execute("""
            UPDATE wazuh_ingestion_scan
            SET completed_upper = active_upper, active_lower = NULL,
                active_upper = NULL, cursor_json = NULL, revision = revision + 1
            WHERE id = 1
        """)
    else:
        connection.execute("""
            UPDATE wazuh_ingestion_scan
            SET cursor_json = ?, revision = revision + 1
            WHERE id = 1
        """, (json.dumps(cursor),))
    return Scan(scan.revision + 1, scan.lower, scan.upper, cursor)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migration SQLite additive v2.")
    parser.add_argument("--database", type=Path, required=True)
    migrate_ingestion_schema(parser.parse_args().database)
