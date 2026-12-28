"""Ingestion bornée du flux Wazuh et validation atomique des pages."""

import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.services import database, ingestion_store
from app.services import intelligence
from starlette.concurrency import run_in_threadpool
from app.services.detection_engine.correlation_engine import CorrelationEngine
from app.services.detection_engine.normalizer import normalize_alert
from app.services.detection_engine.risk_scorer import RiskScorer
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.indexer_client import IndexerClient


PENDING_LOOKUP_LIMIT = 1000


class InvalidIndexerPage(RuntimeError):
    """La réponse ne permet pas de poursuivre sans risquer une perte."""


def cursor_key(cursor: list) -> tuple:
    if (
        not isinstance(cursor, list) or len(cursor) != 3
        or (cursor[0] is not None and type(cursor[0]) is not int)
        or not all(isinstance(part, str) and part for part in cursor[1:])
    ):
        raise InvalidIndexerPage("Curseur Indexer invalide.")
    return (float("-inf") if cursor[0] is None else cursor[0], *cursor[1:])


def read_page(response: dict, previous: list | None, limit: int) -> tuple[list, int]:
    if not isinstance(response, dict):
        raise InvalidIndexerPage("Réponse Indexer invalide.")
    shards = response.get("_shards", {})
    if (
        response.get("timed_out") or response.get("terminated_early")
        or not isinstance(shards, dict) or shards.get("failed", 0) != 0
    ):
        raise InvalidIndexerPage("Réponse Indexer partielle.")
    hits = response.get("hits")
    if not isinstance(hits, dict) or not isinstance(hits.get("hits"), list):
        raise InvalidIndexerPage("Liste d'alertes Indexer invalide.")
    items = hits["hits"]
    if len(items) > limit:
        raise InvalidIndexerPage("Taille de page Indexer inattendue.")
    last = cursor_key(previous) if previous is not None else None
    for hit in items:
        if not isinstance(hit, dict):
            raise InvalidIndexerPage("Alerte Indexer invalide.")
        current = cursor_key(hit.get("sort"))
        if last is not None and current <= last:
            raise InvalidIndexerPage("Curseur Indexer non strictement croissant.")
        if any(
            hit.get(field) is not None and hit.get(field) != value
            for field, value in zip(("_id", "_index"), current[1:])
        ):
            raise InvalidIndexerPage("Identité Indexer incompatible avec le tri.")
        last = current
    total = hits.get("total", 0)
    if isinstance(total, dict):
        total = total.get("value", 0)
    return items, total if type(total) is int else 0


def direct_detection(candidate: dict, event: dict) -> dict:
    source_id = event["source_event_id"]
    timestamp = event["timestamp"]
    agent = event["agent"]
    return {
        **candidate,
        "fingerprint": f'{candidate["rule_id"]}|{agent["id"]}|{source_id}',
        "agent_id": agent["id"],
        "agent_name": agent.get("name"),
        "timestamp": timestamp,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "occurrence_count": 1,
        "source_event_ids": [source_id],
        "source_events": [{
            "source_event_id": source_id,
            "event_timestamp": timestamp,
        }],
        "event_details": event["event"],
        "status": "open",
    }


class IngestionService:
    """Traite une page par transaction courte, sans appel réseau sous verrou."""

    def __init__(self, client: IndexerClient):
        self.client = client
        self.rules = RuleEngine()
        self.correlation = CorrelationEngine()
        self.risk = RiskScorer()

    async def run(self, *, size: int, max_pages: int, overlap_seconds: int) -> dict:
        if not 1 <= size <= 100 or not 1 <= max_pages <= 20:
            raise ValueError("Limites d'ingestion invalides.")
        if not 0 <= overlap_seconds <= 86400:
            raise ValueError("Recouvrement d'ingestion invalide.")
        scan = ingestion_store.open_scan(datetime.now(timezone.utc), overlap_seconds)
        result = dict.fromkeys((
            "total_alerts_available", "alerts_analyzed", "events_fetched",
            "events_new", "events_already_processed", "events_invalid",
            "events_processed", "events_errors", "candidate_events",
            "pending_events_saved", "pending_events_available",
            "correlation_events_consumed", "detections_generated",
            "detections_persisted", "duplicates", "pages_processed",
            "pages_fetched",
        ), 0)
        result.update(
            status="success", detections=[], persistence_results=[],
            risk_formula_version=self.risk.FORMULA_VERSION,
        )
        finished = False
        for _ in range(max_pages):
            page_response = await self.client.fetch_ingestion_page(
                size=size, lower=scan.lower, upper=scan.upper, cursor=scan.cursor,
            )
            hits, total = read_page(page_response, scan.cursor, size)
            if result["pages_fetched"] == 0:
                result["total_alerts_available"] = total
            result["pages_fetched"] += 1
            result["events_fetched"] += len(hits)

            finished = len(hits) < size
            cursor = hits[-1]["sort"] if hits else scan.cursor
            with database.ingestion_transaction() as connection:
                ingestion_store.verify_scan(connection, scan)
                if hits:
                    self.process_page(connection, hits, scan.upper, result)
                    result["pages_processed"] += 1
                scan = ingestion_store.advance_scan(connection, scan, cursor, finished)
                result["checkpoint"] = database.get_ingestion_checkpoint()

            if hits:
                await run_in_threadpool(intelligence.automatic, hits)
            if finished:
                break
        result["has_more"] = not finished
        return result

    def process_page(
        self, connection: sqlite3.Connection, hits: list,
        fallback_time: str, result: dict,
    ) -> None:
        detections = []
        groups: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
        confirmed = []
        for hit in hits:
            _, source_id, index = hit["sort"]
            rejection = None
            event = None
            timestamp = fallback_time
            if not hit.get("_id") or not hit.get("_index"):
                rejection = "missing_identity"
            else:
                try:
                    event = normalize_alert(hit)
                    timestamp = database.normalize_utc_timestamp(event["timestamp"])
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    rejection = "invalid_alert"

            claim = database.claim_ingestion_event(source_id, timestamp)
            ingestion_store.bind_source(connection, source_id, index)
            if not claim["claimed"]:
                if claim["reason"] != "already_processed":
                    raise ingestion_store.IngestionConflict("Réservation SQLite active.")
                result["events_already_processed"] += 1
                result["duplicates"] += 1
                continue

            result["events_new"] += 1
            if rejection is None:
                result["alerts_analyzed"] += 1
                event["source_event_id"] = source_id
                for candidate in self.rules.evaluate_event(event):
                    if candidate["status"] != "correlation_required":
                        detections.append(direct_detection(candidate, event))
                        continue
                    result["candidate_events"] += 1
                    agent_id = event["agent"].get("id")
                    username = event["event"].get("username")
                    if not agent_id or not username:
                        rejection = "missing_correlation_fields"
                        continue
                    result["pending_events_saved"] += database.save_pending_correlation_event(event)
                    groups[(agent_id, username)].append(timestamp)

            if rejection is not None:
                result["events_invalid"] += 1
            confirmed.append((source_id, timestamp, rejection))

        window = timedelta(seconds=self.correlation.time_window_seconds + 1)
        pending_count = 0
        for (agent_id, username), times in groups.items():
            pending = database.list_pending_correlation_events(
                agent_id, username,
                from_timestamp=(datetime.fromisoformat(min(times)) - window).isoformat(),
                to_timestamp=(datetime.fromisoformat(max(times)) + window).isoformat(),
                limit=PENDING_LOOKUP_LIMIT + 1,
            )
            if len(pending) > PENDING_LOOKUP_LIMIT:
                raise ingestion_store.IngestionConflict(
                    "Trop de candidats pour la fenêtre interrogée."
                )
            pending_count += len(pending)
            detections.extend(self.correlation.correlate_events(pending))
        result["pending_events_available"] += pending_count

        for detection in detections:
            risk = self.risk.score(detection)
            detection.update(
                risk_score=risk["risk_score"], risk_level=risk["risk_level"],
                risk_assessment=risk,
            )
            source_events = detection["source_events"]
            saved = database.save_detection(detection, source_events=source_events)
            result["persistence_results"].append(saved)
            if saved.get("saved"):
                result["detections_persisted"] += 1
            elif saved.get("reason") == "duplicate_events":
                result["duplicates"] += 1
            else:
                raise RuntimeError("Persistance de la détection non confirmée.")
            if detection["rule_id"] in (
                "CS-AUTH-001", "CS-DB-002"
            ):
                result["correlation_events_consumed"] += database.mark_correlation_events_consumed(
                    [source["source_event_id"] for source in source_events]
                )

        for source_id, timestamp, rejection in confirmed:
            database.complete_ingestion_event(
                source_id, timestamp, rejection_reason=rejection,
            )
            if rejection is None:
                result["events_processed"] += 1

        result["detections"].extend(detections)
        result["detections_generated"] += len(detections)
