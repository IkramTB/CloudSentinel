from fastapi import APIRouter, HTTPException, Query
import httpx
import logging

from app.services.indexer_client import IndexerClient
from app.services.detection_engine.normalizer import normalize_alert
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.detection_engine.correlation_engine import CorrelationEngine
from app.services.detection_engine.risk_scorer import RiskScorer
from app.services.database import save_detection, list_detections

router = APIRouter(
    prefix="/api/detections",
    tags=["Detection Engine"],
)

logger = logging.getLogger(__name__)


@router.get("/")
def get_detections(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = Query(default=None),
):
    """Consulte uniquement les détections déjà enregistrées."""

    try:
        return list_detections(
            limit=limit,
            offset=offset,
            status=status,
        )
    except Exception:
        logger.exception("Erreur lors de la consultation des détections.")
        raise HTTPException(
            status_code=500,
            detail="Impossible de consulter les détections.",
        )


@router.post("/run")
async def run_detection(
    size: int = Query(default=100, ge=1, le=100),
):
    """Exécute le moteur de détection et persiste ses résultats."""

    client = None

    try:
        client = IndexerClient()
        result = await client.get_alerts(size=size)

        hits = result.get("hits", {})
        total = hits.get("total", {})
        raw_alerts = hits.get("hits", [])

        if isinstance(total, dict):
            total = total.get("value", 0)

        rule_engine = RuleEngine()
        correlation_engine = CorrelationEngine()
        risk_scorer = RiskScorer()

        normalized_events = []
        candidate_events = []
        detections = []

        for alert in raw_alerts:
            event = normalize_alert(alert)
            event["source_event_id"] = alert.get("_id")

            normalized_events.append(event)

            candidates = rule_engine.evaluate_event(event)

            for candidate in candidates:
                if candidate["status"] == "correlation_required":
                    candidate_events.append(event)
                    continue

                source_id = event.get("source_event_id")
                if not source_id:
                    continue

                timestamp = event["timestamp"]

                detections.append({
                    **candidate,
                    "fingerprint": (
                        f'{candidate["rule_id"]}|'
                        f'{event["agent"]["id"]}|{source_id}'
                    ),
                    "agent_id": event["agent"]["id"],
                    "agent_name": event["agent"]["name"],
                    "timestamp": timestamp,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "occurrence_count": 1,

                    "source_event_ids": [source_id],
                    "source_events": [
                        {
                            "source_event_id": source_id,
                            "event_timestamp": timestamp,
                        }
                    ],
                    "event_details": event["event"],
                    "status": "open",
                })

        correlated = correlation_engine.correlate_events(
            candidate_events
        )
        detections.extend(correlated)

        persistence_results = []

        for detection in detections:
            source_events = detection.get("source_events", [])

            if not source_events:
                continue

            risk = risk_scorer.score(
                detection,
                anomaly_score=0.0,
                asset_criticality="unknown",
            )

            detection["risk_score"] = risk["risk_score"]
            detection["risk_level"] = risk["risk_level"]
            detection["risk_assessment"] = risk

            saved = save_detection(
                detection,
                source_events=source_events,
            )
            persistence_results.append(saved)

        return {
            "status": "success",
            "total_alerts_available": total,
            "alerts_analyzed": len(normalized_events),
            "candidate_events": len(candidate_events),
            "detections_generated": len(detections),
            "detections_persisted": sum(
                1 for item in persistence_results if item["saved"]
            ),
            "risk_formula_version": risk_scorer.FORMULA_VERSION,
            "persistence_results": persistence_results,
            "detections": detections,
        }

    except httpx.HTTPError:
        logger.exception("Erreur de communication avec Wazuh Indexer.")
        raise HTTPException(
            status_code=502,
            detail="Erreur de communication avec Wazuh Indexer.",
        )

    except Exception:
        logger.exception("Erreur lors de l'exécution du moteur de détection.")
        raise HTTPException(
            status_code=500,
            detail="Erreur lors de l'exécution du moteur de détection.",
        )

    finally:
        if client is not None:
            await client.close()
