
from fastapi import APIRouter, HTTPException, Query
import httpx
import logging

from app.services.indexer_client import IndexerClient
from app.services.detection_engine.normalizer import normalize_alert
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.detection_engine.correlation_engine import CorrelationEngine
from app.services.detection_engine.risk_scorer import RiskScorer

from app.services.database import (
    save_detection,
    list_detections,
    save_pending_correlation_event,
    list_pending_correlation_events,
    mark_correlation_events_consumed,
)


router = APIRouter(
    prefix="/api/detections",
    tags=["Detection Engine"],
)

logger = logging.getLogger(__name__)


@router.get("/")
def get_detections(
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = None,
):
    """Retourne les détections enregistrées dans la base de données."""

    try:
        return list_detections(
            limit=limit,
            offset=offset,
            status=status,
        )

    except Exception:
        logger.exception(
            "Erreur lors de la récupération des détections."
        )

        raise HTTPException(
            status_code=500,
            detail="Erreur interne lors de la récupération des détections.",
        )


@router.post("/run")
async def run_detection(
    size: int = Query(default=100, ge=1, le=100),
):
    """
    Exécute le moteur de détection :
    1. Récupération des alertes Wazuh.
    2. Normalisation des événements.
    3. Évaluation des règles.
    4. Persistance des événements en attente.
    5. Corrélation persistante.
    6. Évaluation du risque.
    7. Enregistrement des détections.
    8. Consommation des événements corrélés.
    """

    client = None

    try:
        # =====================================================
        # 1. RÉCUPÉRATION DES ALERTES WAZUH
        # =====================================================

        client = IndexerClient()

        raw_alerts = []
        total = 0
        first_page = True

        async for page in client.iter_alert_pages(
            page_size=size
        ):
            hits = page.get("hits", {})

            page_total = hits.get("total", 0)
            page_alerts = hits.get("hits", [])

            if first_page:
                if isinstance(page_total, dict):
                    total = page_total.get("value", 0)
                else:
                    total = page_total

                first_page = False

            raw_alerts.extend(page_alerts)

        logger.info(
            "Pagination Wazuh terminée : %s alertes récupérées sur %s.",
            len(raw_alerts),
            total,
        )

        # =====================================================
        # 2. INITIALISATION DES MOTEURS
        # =====================================================

        rule_engine = RuleEngine()
        correlation_engine = CorrelationEngine()
        risk_scorer = RiskScorer()

        normalized_events = []
        candidate_events = []
        detections = []

        # =====================================================
        # 3. NORMALISATION ET ÉVALUATION DES RÈGLES
        # =====================================================

        for alert in raw_alerts:

            event = normalize_alert(alert)

            event["source_event_id"] = alert.get("_id")

            normalized_events.append(event)

            candidates = rule_engine.evaluate_event(event)

            for candidate in candidates:

                # Les événements nécessitant une corrélation
                # seront enregistrés dans SQLite.
                if candidate["status"] == "correlation_required":

                    candidate_events.append(event)
                    continue

                source_id = event.get("source_event_id")

                if not source_id:
                    logger.warning(
                        "Événement ignoré : identifiant source absent."
                    )
                    continue

                timestamp = event.get("timestamp")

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

        # =====================================================
        # 4. PERSISTANCE DES ÉVÉNEMENTS EN ATTENTE
        # =====================================================

        pending_events_saved = 0

        for event in candidate_events:

            source_id = event.get("source_event_id")

            if not source_id:
                logger.warning(
                    "Événement de corrélation ignoré : "
                    "identifiant source absent."
                )
                continue

            try:
                saved_pending = save_pending_correlation_event(
                    event
                )

                if saved_pending:
                    pending_events_saved += 1

            except (ValueError, TypeError, AttributeError):
                logger.exception(
                    "Impossible d'enregistrer l'événement "
                    "de corrélation %s.",
                    source_id,
                )
                raise

        logger.info(
            "%s nouveaux événements enregistrés en attente de corrélation.",
            pending_events_saved,
        )

        # =====================================================
        # 5. RÉCUPÉRATION DES ÉVÉNEMENTS EN ATTENTE
        # =====================================================

        pending_events = list_pending_correlation_events()

        logger.info(
            "%s événements disponibles pour la corrélation persistante.",
            len(pending_events),
        )

        # =====================================================
        # 6. CORRÉLATION PERSISTANTE
        # =====================================================

        correlated = correlation_engine.correlate_events(
            pending_events
        )

        detections.extend(correlated)

        logger.info(
            "%s détections issues de la corrélation.",
            len(correlated),
        )

        # =====================================================
        # 7. ÉVALUATION DU RISQUE ET PERSISTANCE
        # =====================================================

        persistence_results = []
        correlation_events_consumed = 0

        for detection in detections:

            source_events = detection.get("source_events", [])

            if not source_events:
                continue

            # Calcul du risque
            risk = risk_scorer.score(
                detection,
                anomaly_score=0.0,
                asset_criticality="unknown",
            )

            detection["risk_score"] = risk["risk_score"]
            detection["risk_level"] = risk["risk_level"]
            detection["risk_assessment"] = risk

            # Enregistrement de la détection et des événements sources
            saved = save_detection(
                detection,
                source_events=source_events,
            )

            persistence_results.append(saved)

            # =================================================
            # 8. CONSOMMATION APRÈS PERSISTANCE CONFIRMÉE
            # =================================================

            persistence_confirmed = (
                saved.get("saved") is True
                or saved.get("reason") == "duplicate_events"
            )

            if persistence_confirmed:

                source_event_ids = [
                    event["source_event_id"]
                    for event in source_events
                    if event.get("source_event_id")
                ]

                consumed_count = mark_correlation_events_consumed(
                    source_event_ids
                )

                correlation_events_consumed += consumed_count

                logger.info(
                    "%s événements marqués comme consommés.",
                    consumed_count,
                )

        # =====================================================
        # 9. RÉPONSE API
        # =====================================================

        return {
            "status": "success",

            "total_alerts_available": total,
            "alerts_analyzed": len(normalized_events),

            "candidate_events": len(candidate_events),

            "pending_events_saved": pending_events_saved,
            "pending_events_available": len(pending_events),
            "correlation_events_consumed": (
                correlation_events_consumed
            ),

            "detections_generated": len(detections),

            "detections_persisted": sum(
                1
                for item in persistence_results
                if item.get("saved") is True
            ),

            "risk_formula_version": risk_scorer.FORMULA_VERSION,

            "persistence_results": persistence_results,
            "detections": detections,
        }

    # =========================================================
    # 10. GESTION DES ERREURS
    # =========================================================

    except httpx.HTTPError:

        logger.exception(
            "Erreur de communication avec Wazuh Indexer."
        )

        raise HTTPException(
            status_code=502,
            detail="Erreur de communication avec Wazuh Indexer.",
        )

    except Exception:

        logger.exception(
            "Erreur lors de l'exécution du moteur de détection."
        )

        raise HTTPException(
            status_code=500,
            detail="Erreur lors de l'exécution du moteur de détection.",
        )

    finally:

        if client is not None:
            await client.close()
