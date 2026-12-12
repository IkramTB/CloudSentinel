"""Migration SQLite v7, index de recherche validé en laboratoire."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3


def migrate_analytics_schema(path: Path):
    if not path.is_file():
        raise FileNotFoundError("Base existante requise.")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 7:
            return
        if version != 6:
            raise ValueError("Schéma v6 requis.")
        connection.execute("""
            CREATE INDEX idx_detections_rule_seen
            ON detections(rule_id,last_seen DESC,id DESC)
        """)
        connection.execute("PRAGMA user_version=7")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    migrate_analytics_schema(parser.parse_args().database)
