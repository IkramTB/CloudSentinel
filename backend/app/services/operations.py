"""Rétention prudente et état opérationnel sans événements ni secrets."""

import asyncio
import sqlite3
import time

from fastapi import HTTPException

from app.core.config import bounded_int, flag
from app.services import accounts, database
from app.services.indexer_client import IndexerClient
from app.services.wazuh_client import WazuhClient


def retention(dry_run, limit, actor_id, request_id):
    if not dry_run and not flag("CLOUDSENTINEL_RETENTION_APPLY"):
        accounts.audit("retention.denied", 403, request_id, actor_id)
        raise HTTPException(403, "Exécution de rétention désactivée.")
    now = int(time.time())
    audit_days = bounded_int("CLOUDSENTINEL_AUDIT_DAYS", 90, 1, 3650)
    consumed_days = bounded_int("CLOUDSENTINEL_CONSUMED_DAYS", 30, 1, 3650)
    conditions = {
        "consumed_payloads": ("pending_correlation_events", """
            status = 'consumed' AND payload_json <> '{}' AND unixepoch(consumed_at) < ?
        """, now - consumed_days * 86400),
        "audit": ("security_audit", "at < ?", now - audit_days * 86400),
        "expired_sessions": ("security_sessions", "expires_at <= ?", now),
    }
    counts = {}
    with accounts.security_connection(write=True) as connection:
        if not accounts.is_admin(connection, actor_id):
            raise accounts.AccountConflict
        for name, (table, where, cutoff) in conditions.items():
            selector = f"SELECT rowid FROM {table} WHERE {where} ORDER BY rowid LIMIT ?"
            if dry_run:
                counts[name] = len(connection.execute(selector, (cutoff, limit)).fetchall())
                continue
            statement = (f"UPDATE {table} SET payload_json = '{{}}'" if name == "consumed_payloads"
                         else f"DELETE FROM {table}")
            counts[name] = connection.execute(
                f"{statement} WHERE rowid IN ({selector})", (cutoff, limit)
            ).rowcount
        accounts.audit_row(connection, "retention.preview" if dry_run else "retention.applied",
                           200, request_id, actor_id)
    return {"dry_run": dry_run, "limit_per_category": limit, "counts": counts}


def ingestion_status():
    with accounts.security_connection() as connection:
        cp = dict(connection.execute("""
            SELECT last_event_timestamp, last_success_at FROM ingestion_checkpoint WHERE id = 1
        """).fetchone() or {})
        scan = dict(connection.execute("""
            SELECT revision, active_upper IS NOT NULL AS active, completed_upper
            FROM wazuh_ingestion_scan WHERE id = 1
        """).fetchone() or {})
        expected = {"ingestion.success", "ingestion.conflict", "ingestion.error"}
        outcomes = {row[0]: row[1] for row in connection.execute("""
            SELECT event, count(*) FROM security_audit
            WHERE event IN ('ingestion.success','ingestion.conflict','ingestion.error')
            GROUP BY event
        """)}
        counts = dict(connection.execute("""
            SELECT count(*) AS registered,
                   count(CASE WHEN status = 'processed' AND error_message IS NOT NULL THEN 1 END)
                       AS rejected
            FROM ingestion_events
        """).fetchone())
    return {"checkpoint": cp, "scan": scan, "events": counts,
            "audit_outcomes": {event: outcomes.get(event, 0) for event in sorted(expected)}}


class Readiness:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.checked_at = float("-inf")
        self.upstream_ok = False

    async def ready(self) -> bool:
        try:
            with database.get_connection() as connection:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (3, 4, 5, 6, 7) or not connection.execute("""
                    SELECT 1 FROM security_users WHERE role='admin' AND active=1 LIMIT 1
                """).fetchone():
                    return False
        except sqlite3.Error:
            return False

        async with self.lock:
            if time.monotonic() - self.checked_at >= 15:
                manager, indexer = await asyncio.gather(
                    self.check_upstream(WazuhClient, "get_manager_status"),
                    self.check_upstream(IndexerClient, "get_alerts", size=1),
                )
                self.upstream_ok = manager and indexer
                self.checked_at = time.monotonic()
        return self.upstream_ok

    @staticmethod
    async def check_upstream(factory, operation, **kwargs):
        client = None
        try:
            client = factory()
            result = await asyncio.wait_for(getattr(client, operation)(**kwargs), timeout=3)
            if not isinstance(result, dict):
                return False
            if operation == "get_manager_status":
                items = result.get("data", {}).get("affected_items") or []
                return bool(items) and all(
                    items[0].get(service) == "running"
                    for service in ("wazuh-analysisd", "wazuh-remoted", "wazuh-db")
                )
            return (isinstance(result.get("hits", {}).get("hits"), list)
                    and not result.get("timed_out")
                    and not result.get("_shards", {}).get("failed", 0))
        except Exception:
            return False
        finally:
            if client is not None:
                try:
                    await client.close()
                except Exception:
                    pass
