import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services import database, ingestion_store
from app.services.indexer_client import IndexerClient
from app.services.ingestion_service import IngestionService, InvalidIndexerPage


@pytest.fixture
def temporary_ingestion(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "ingestion.db")
    database.initialize_database()
    return datetime.now(timezone.utc).replace(microsecond=0)


def alert(name, time, *, finding=True, index="wazuh-alerts-test"):
    return {
        "_id": name, "_index": index,
        "sort": [int(time.timestamp() * 1000), name, index],
        "_source": {
            "@timestamp": time.isoformat(),
            "agent": {"id": "001", "name": "test"},
            "rule": {
                "id": "751" if finding else "test-unmatched",
                "groups": ["syscheck", "syscheck_registry", "deleted"],
            },
        },
    }


class FakeIndexer:
    def __init__(self, items=()):
        self.items = list(items)
        self.requests = []

    async def fetch_ingestion_page(self, *, size, lower, upper, cursor):
        self.requests.append((lower, upper, cursor))
        selected = [
            hit for hit in sorted(self.items, key=lambda hit: hit["sort"])
            if (cursor is None or hit["sort"] > cursor)
            and (lower is None or hit["sort"][0] >= datetime.fromisoformat(lower).timestamp() * 1000)
            and hit["sort"][0] <= datetime.fromisoformat(upper).timestamp() * 1000
        ]
        return {"hits": {"total": {"value": len(selected)}, "hits": selected[:size]}}


def run(client, *, size=10, max_pages=5, overlap=300):
    return asyncio.run(IngestionService(client).run(
        size=size, max_pages=max_pages, overlap_seconds=overlap,
    ))


def registry():
    with database.get_connection() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT * FROM ingestion_events ORDER BY source_event_id"
        )]


def test_first_scan_resumes_at_same_timestamp_under_page_limit(temporary_ingestion):
    old = temporary_ingestion - timedelta(days=20)
    client = FakeIndexer([alert("a", old), alert("b", old), alert("c", old)])
    first = run(client, size=1, max_pages=2)
    next_run = run(client, size=1)
    assert first["checkpoint"]["last_event_id"] == "b"
    assert first["has_more"]
    assert first["pages_processed"] == 2
    assert client.requests[0][0] is None
    assert client.requests[0][1] == client.requests[2][1]
    assert client.requests[2][2] == client.items[1]["sort"]
    assert next_run["events_processed"] == 1
    assert not next_run["has_more"]
    assert next_run["checkpoint"]["last_event_id"] == "c"
    assert database.list_detections()["total"] == 3


def test_overlap_replay_late_and_outside_window(temporary_ingestion):
    earlier = temporary_ingestion - timedelta(minutes=1)
    client = FakeIndexer([alert("initial", earlier)])
    run(client)
    client.items.extend([
        alert("late", earlier - timedelta(minutes=1)),
        alert("outside", earlier - timedelta(hours=1)),
        alert("new", temporary_ingestion, finding=False),
    ])
    result = run(client)
    assert result["events_new"] == 2
    assert result["events_already_processed"] == 1
    assert result["events_processed"] == 2
    assert result["checkpoint"]["last_event_id"] == "new"
    assert {row["source_event_id"] for row in registry()} == {"late", "initial", "new"}
    assert run(client)["events_new"] == 0
    assert database.list_detections()["total"] == 2


def test_empty_scan(temporary_ingestion):
    result = run(FakeIndexer())
    assert not result["has_more"]
    assert result["pages_processed"] == 0
    assert result["events_fetched"] == 0
    assert result["checkpoint"]["last_event_id"] is None


def test_invalid_alerts_are_terminal_and_do_not_advance_business_checkpoint(temporary_ingestion):
    old = temporary_ingestion - timedelta(minutes=1)
    malformed = alert("a", old)
    malformed["_source"]["@timestamp"] = "invalide"
    missing = alert("b", old)
    del missing["_source"]["@timestamp"]
    missing_identity = alert("c", old)
    del missing_identity["_id"]
    result = run(FakeIndexer([malformed, missing, missing_identity]))
    assert result["events_invalid"] == 3
    assert result["events_processed"] == 0
    assert result["checkpoint"]["last_event_id"] is None
    assert [row["error_message"] for row in registry()] == [
        "invalid_alert", "invalid_alert", "missing_identity",
    ]
    assert run(FakeIndexer([malformed, missing, missing_identity]))["events_already_processed"] == 3


def test_utc_offset_is_normalized(temporary_ingestion):
    offset = timezone(timedelta(hours=2))
    item = alert("date", temporary_ingestion.astimezone(offset))
    assert run(FakeIndexer([item]))["checkpoint"]["last_event_timestamp"] == temporary_ingestion.isoformat()


@pytest.mark.parametrize("interruption", ["reservation", "persistence", "confirmation", "cursor"])
def test_page_rolls_back_at_every_interruption(temporary_ingestion, monkeypatch, interruption):
    client = FakeIndexer([alert("one", temporary_ingestion)])
    target, operation = {
        "reservation": (database, "claim_ingestion_event"),
        "persistence": (database, "save_detection"),
        "confirmation": (database, "complete_ingestion_event"),
        "cursor": (ingestion_store, "advance_scan"),
    }[interruption]
    real = getattr(target, operation)

    def fail_after_write(*args, **kwargs):
        real(*args, **kwargs)
        raise RuntimeError("synthetic interruption")

    with monkeypatch.context() as patch:
        patch.setattr(target, operation, fail_after_write)
        with pytest.raises(RuntimeError, match="synthetic interruption"):
            run(client)
    assert registry() == []
    assert database.list_detections()["total"] == 0
    assert database.get_ingestion_checkpoint()["last_event_id"] is None
    assert run(client)["events_processed"] == 1
    assert run(client)["events_already_processed"] == 1
    assert database.list_detections()["items"][0]["occurrence_count"] == 1


def test_already_reserved_event_prevents_checkpoint_then_can_be_reclaimed(temporary_ingestion):
    item = alert("one", temporary_ingestion)
    database.claim_ingestion_event("one", temporary_ingestion.isoformat())
    with pytest.raises(ingestion_store.IngestionConflict):
        run(FakeIndexer([item]))
    assert database.get_ingestion_checkpoint()["last_event_id"] is None
    with database.get_connection() as connection:
        connection.execute("UPDATE ingestion_events SET last_attempt_at = '2000-01-01T00:00:00Z'")
    assert run(FakeIndexer([item]))["events_processed"] == 1
    assert registry()[0]["attempt_count"] == 2


def test_identifier_collision_fails_without_advancing(temporary_ingestion):
    old = temporary_ingestion - timedelta(minutes=1)
    first = alert("same", old)
    run(FakeIndexer([first]))
    second = alert("same", temporary_ingestion, index="wazuh-alerts-other")
    with pytest.raises(ingestion_store.IngestionConflict):
        run(FakeIndexer([first, second]))
    assert database.get_ingestion_checkpoint()["last_event_timestamp"] == old.isoformat()


def test_timeout_on_second_page_preserves_first_page(temporary_ingestion):
    items = [alert("one", temporary_ingestion), alert("two", temporary_ingestion)]

    class InterruptedIndexer(FakeIndexer):
        async def fetch_ingestion_page(self, **kwargs):
            if kwargs["cursor"] is not None:
                raise httpx.ReadTimeout("synthetic timeout")
            return await super().fetch_ingestion_page(**kwargs)

    with pytest.raises(httpx.ReadTimeout):
        run(InterruptedIndexer(items), size=1)
    assert database.get_ingestion_checkpoint()["last_event_id"] == "one"
    assert run(FakeIndexer(items), size=1)["events_new"] == 1


@pytest.mark.parametrize("response", [
    [], {"hits": {}},
    {"timed_out": True, "hits": {"hits": []}},
    {"_shards": {"failed": 1}, "hits": {"hits": []}},
    {"hits": {"hits": [{"sort": [4, "id"]}]}},
])
def test_invalid_or_partial_response_never_advances(temporary_ingestion, response):
    class InvalidIndexer:
        async def fetch_ingestion_page(self, **kwargs):
            return response

    with pytest.raises(InvalidIndexerPage):
        run(InvalidIndexer())
    assert database.get_ingestion_checkpoint()["last_event_id"] is None


def test_concurrent_requests_cannot_commit_same_page(temporary_ingestion):
    async def exercise():
        ready = asyncio.Event()
        clients_at_fetch = 0

        class ConcurrentIndexer(FakeIndexer):
            async def fetch_ingestion_page(self, **kwargs):
                nonlocal clients_at_fetch
                clients_at_fetch += 1
                if clients_at_fetch == 2:
                    ready.set()
                await asyncio.wait_for(ready.wait(), timeout=5)
                return await super().fetch_ingestion_page(**kwargs)

        items = [alert("one", temporary_ingestion)]
        return await asyncio.gather(*(
            IngestionService(ConcurrentIndexer(items)).run(
                size=10, max_pages=1, overlap_seconds=300,
            ) for _ in range(2)
        ), return_exceptions=True)

    outcomes = asyncio.run(exercise())
    assert sum(isinstance(item, ingestion_store.IngestionConflict) for item in outcomes) == 1
    assert sum(isinstance(item, dict) for item in outcomes) == 1
    assert database.list_detections()["items"][0]["occurrence_count"] == 1


def test_migration_preserves_legacy_checkpoint_and_registry(temporary_ingestion):
    database.claim_ingestion_event("legacy", temporary_ingestion.isoformat())
    database.complete_ingestion_event("legacy", temporary_ingestion.isoformat())
    with database.get_connection() as connection:
        connection.execute("DROP TABLE wazuh_ingestion_scan")
        connection.execute("DROP TABLE wazuh_event_identity")
        connection.execute("PRAGMA user_version = 0")
    with pytest.raises(ingestion_store.IngestionNotReady):
        run(FakeIndexer())
    for _ in range(2):
        ingestion_store.migrate_ingestion_schema(database.DATABASE_PATH)
    assert database.get_ingestion_checkpoint()["last_event_id"] == "legacy"
    assert run(FakeIndexer([alert("legacy", temporary_ingestion)]))["events_already_processed"] == 1


def test_indexer_search_contract():
    def handler(request):
        query = json.loads(request.content)
        assert request.url.path == "/wazuh-alerts-*/_search"
        assert query["size"] == 2
        assert list(query["sort"][2]) == ["_index"]
        assert query["search_after"] == [10, "event", "test"]
        conditions = query["query"]["bool"]["should"]
        assert conditions[0]["range"]["@timestamp"] == {
            "lte": "2026-01-01T00:01:00Z", "gte": "2026-01-01T00:00:00Z",
        }
        return httpx.Response(200, json={"hits": {"hits": []}})

    async def exercise():
        client = IndexerClient.__new__(IndexerClient)
        client.client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler), base_url="https://indexer.invalid",
        )
        try:
            await client.fetch_ingestion_page(
                size=2, lower="2026-01-01T00:00:00Z", upper="2026-01-01T00:01:00Z",
                cursor=[10, "event", "test"],
            )
        finally:
            await client.close()

    asyncio.run(exercise())


def test_out_of_order_page_is_refused_before_any_write(temporary_ingestion):
    class UnorderedIndexer:
        async def fetch_ingestion_page(self, **kwargs):
            return {"hits": {"hits": [
                alert("b", temporary_ingestion), alert("a", temporary_ingestion),
            ]}}

    with pytest.raises(InvalidIndexerPage):
        run(UnorderedIndexer())
    assert registry() == []
    assert database.get_ingestion_checkpoint()["last_event_id"] is None


def test_failed_legacy_claim_can_be_retried(temporary_ingestion):
    database.claim_ingestion_event("retry", temporary_ingestion.isoformat())
    database.fail_ingestion_event("retry", "synthetic failure")
    result = run(FakeIndexer([alert("retry", temporary_ingestion)]))
    assert result["events_processed"] == 1
    event, = registry()
    assert event["attempt_count"] == 2
    assert event["error_message"] is None


def test_malformed_indexer_json_becomes_upstream_error():
    async def exercise():
        client = IndexerClient.__new__(IndexerClient)
        client.client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _: httpx.Response(200, text="invalid")),
            base_url="https://indexer.invalid",
        )
        try:
            with pytest.raises(httpx.DecodingError):
                await client.fetch_ingestion_page(
                    size=1, lower=None, upper="2026-01-01T00:00:00Z", cursor=None,
                )
        finally:
            await client.close()

    asyncio.run(exercise())


def test_postgresql_persistent_correlation(temporary_ingestion):
    base = temporary_ingestion - timedelta(minutes=1)

    def postgres_hit(i):
        time = base + timedelta(seconds=i)
        name = f"postgresql-{i}"

        return {
            "_id": name,
            "_index": "wazuh-alerts-test",
            "sort": [
                int(time.timestamp() * 1000),
                name,
                "wazuh-alerts-test"
            ],
            "_source": {
                "@timestamp": time.isoformat(),
                "agent": {
                    "id": "000",
                    "name": "wazuh"
                },
                "location": "/var/ossec/logs/cloudsentinel-postgresql.log",
                "rule": {
                    "id": "50512",
                    "level": 9,
                    "groups": [
                        "postgresql_log",
                        "authentication_failed"
                    ]
                },
                "full_log": (
                    "[2026-12-27 00:00:00.000 UTC] "
                    "127.0.0.1: FATAL:  "
                    'password authentication failed for user "cloudsentinel_lab"'
                )
            }
        }

    client = FakeIndexer([
        postgres_hit(i) for i in range(3)
    ])

    first = run(client)

    assert first["events_processed"] == 3

    with database.get_connection() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM detections WHERE rule_id = ?",
            ("CS-DB-001",)
        ).fetchone()[0] == 3

        assert conn.execute(
            "SELECT COUNT(*) FROM pending_correlation_events WHERE status = ?",
            ("pending",)
        ).fetchone()[0] == 3

    client.items.extend([
        postgres_hit(3),
        postgres_hit(4)
    ])

    second = run(client)

    assert second["events_processed"] == 2

    with database.get_connection() as conn:
        counts = dict(conn.execute(
            "SELECT rule_id, COUNT(*) FROM detections GROUP BY rule_id"
        ).fetchall())

        assert counts == {
            "CS-DB-001": 5,
            "CS-DB-002": 1
        }

        assert conn.execute(
            "SELECT COUNT(*) FROM pending_correlation_events WHERE status = ?",
            ("consumed",)
        ).fetchone()[0] == 5

        assert conn.execute(
            "SELECT COUNT(*) FROM detection_events"
        ).fetchone()[0] == 10

    replay = run(client)

    assert replay["events_new"] == 0
    assert database.list_detections()["total"] == 6
