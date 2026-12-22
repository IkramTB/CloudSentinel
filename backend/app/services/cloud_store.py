"""Stockage atomique des observations Cloud."""
from contextlib import contextmanager, nullcontext
import json

from app.services.collectors.base import identity
from app.services.database import get_connection


class CloudNotReady(RuntimeError):
    pass


class ObservationConflict(ValueError):
    pass


@contextmanager
def cloud_connection(write=False):
    with get_connection() as connection:
        if connection.execute("PRAGMA user_version").fetchone()[0] not in (4, 5, 6, 7):
            raise CloudNotReady()
        if write:
            connection.execute("BEGIN IMMEDIATE")
        yield connection


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def insert_observation(connection, table, record):
    existing = connection.execute(
        f"SELECT payload_json FROM {table} WHERE id = ?", (record["id"],)
    ).fetchone()
    if existing is not None:
        if existing[0] != record["payload_json"]:
            raise ObservationConflict("Un identifiant déjà observé possède un contenu différent.")
        return False
    fields = ", ".join(record)
    placeholders = ", ".join("?" for _ in record)
    connection.execute(f"INSERT INTO {table} ({fields}) VALUES ({placeholders})", tuple(record.values()))
    return True


def store_asset(connection, run_id, batch, item):
    asset_id = identity(batch.source, batch.scope, item["resource_id"])
    fields = ("resource_id", "account_id", "region", "service", "kind", "name", "observed_at", "status")
    payload = encode({key: value for key, value in item.items() if key != "observed_at"})
    previous = connection.execute(
        "SELECT observed_at, payload_json FROM cloud_assets WHERE id = ?", (asset_id,)
    ).fetchone()
    if previous and item["observed_at"] <= previous[0]:
        if item["observed_at"] == previous[0] and previous[1] != payload:
            raise ObservationConflict("Deux états différents portent le même horodatage.")
        return 0
    connection.execute("""
        INSERT INTO cloud_assets(id, source, scope, resource_id, account_id, region, service,
                                 kind, name, observed_at, status, discovered_at, payload_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET observed_at=excluded.observed_at, name=excluded.name,
            status=excluded.status, kind=excluded.kind, payload_json=excluded.payload_json
    """, (asset_id, batch.source, batch.scope, *(item[key] for key in fields), item["observed_at"], payload))
    if previous is None or previous[1] != payload:
        connection.execute("""
            INSERT INTO cloud_asset_observations VALUES (?, ?, ?, ?)
        """, (run_id, asset_id, item["observed_at"], payload))
        return 1
    return 0


def store_batches(batches, *, db=None):
    results = []
    with (cloud_connection(write=True) if db is None else nullcontext(db)) as connection:
        for batch in batches:
            status = "ok"
            if batch.errors:
                status = "partial" if batch.assets or batch.events or batch.findings else "error"
            run_id = connection.execute("""
                INSERT INTO cloud_runs(source, scope, observed_at, status, counts_json)
                VALUES (?, ?, ?, ?, '{}')
            """, (batch.source, batch.scope, batch.observed_at, status)).lastrowid
            common = {"source": batch.source, "scope": batch.scope, "run_id": run_id}
            counts = {"asset_changes": 0, "findings_added": 0, "events_added": 0}
            for item in batch.assets:
                counts["asset_changes"] += store_asset(connection, run_id, batch, item)
            for item in batch.findings:
                fields = ("control", "account_id", "region", "service", "resource_id", "observed_at", "status", "severity")
                record = {
                    **common, **{key: item[key] for key in fields}, "payload_json": encode(item),
                    "id": identity(batch.source, batch.scope, item["source_uid"], item["resource_id"], item["observed_at"]),
                }
                counts["findings_added"] += insert_observation(connection, "cloud_findings", record)
            for item in batch.events:
                fields = ("account_id", "region", "service", "principal_id", "resource_id", "event_type", "outcome", "event_at")
                record = {
                    **common, **{key: item[key] for key in fields}, "payload_json": encode(item),
                    "id": identity(batch.source, batch.scope, item["source_event_id"]),
                    "ingested_at": batch.observed_at,
                }
                counts["events_added"] += insert_observation(connection, "cloud_events", record)
            counts["errors"] = batch.errors
            connection.execute("UPDATE cloud_runs SET counts_json=? WHERE id=?", (encode(counts), run_id))
            results.append({"id": run_id, "source": batch.source, "scope": batch.scope, "status": status, **counts})
    return results


COLLECTIONS = {
    "assets": ("cloud_assets", "observed_at", ("source", "scope", "service", "status")),
    "findings": ("cloud_findings", "observed_at", ("source", "scope", "service", "status")),
    "events": ("cloud_events", "event_at", ("source", "scope", "service")),
    "runs": ("cloud_runs", "id", ("source", "scope", "status")),
}


def serialize(row):
    data = dict(row)
    for field in ("payload_json", "counts_json"):
        if field in data:
            data[field.removesuffix("_json")] = json.loads(data.pop(field))
    return data


def list_records(collection, *, limit, offset, **filters):
    table, order, valid_filters = COLLECTIONS[collection]
    active = {key: filters[key] for key in valid_filters if filters.get(key) is not None}
    condition = " AND ".join(f"{key} = ?" for key in active) or "1"
    with cloud_connection() as connection:
        rows = connection.execute(
            f"SELECT * FROM {table} WHERE {condition} ORDER BY {order} DESC, id DESC LIMIT ? OFFSET ?",
            (*active.values(), limit, offset),
        )
        return [serialize(row) for row in rows]


def asset_details(asset_id, limit, offset):
    with cloud_connection() as connection:
        asset = connection.execute("SELECT * FROM cloud_assets WHERE id=?", (asset_id,)).fetchone()
        if asset is None:
            return None
        history = connection.execute("""
            SELECT run_id, observed_at, payload_json FROM cloud_asset_observations
            WHERE asset_id=? ORDER BY observed_at DESC, run_id DESC LIMIT ? OFFSET ?
        """, (asset_id, limit, offset))
        return {"asset": serialize(asset), "history": [serialize(row) for row in history]}


def posture(scope):
    with cloud_connection() as connection:
        rows = connection.execute("""
            WITH ranked AS (
                SELECT status, payload_json, row_number() OVER (
                    PARTITION BY source, scope, control, resource_id
                    ORDER BY observed_at DESC, run_id DESC, id DESC
                ) AS rank FROM cloud_findings WHERE (? IS NULL OR scope = ?)
            )
            SELECT status, count(*) AS count FROM ranked
            WHERE rank = 1 AND json_extract(payload_json, '$.tracking_status') <> 'archived'
            GROUP BY status
        """, (scope, scope))
        return {status: count for status, count in rows}
