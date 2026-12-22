import logging

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.core.config import SecurityConfigurationError
from app.core.permissions import require
from app.services import accounts
from app.services import soar
from starlette.concurrency import run_in_threadpool

from app.services.database import list_detections
from app.services.indexer_client import IndexerClient
from app.services.ingestion_service import IngestionService, InvalidIndexerPage
from app.services.ingestion_store import IngestionConflict, IngestionNotReady


router = APIRouter(prefix="/api/detections", tags=["Detection Engine"])
logger = logging.getLogger(__name__)


@router.get("/")
def get_detections(
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    status: str | None = Query(default=None, pattern=r"^[a-z_]{1,32}$"),
    user: dict = Depends(require("read")),
):
    """Retourne les détections enregistrées dans la base de données."""
    try:
        result = list_detections(limit=limit, offset=offset, status=status)
        if user["role"] == "observer":
            fields = {"id", "rule_id", "rule_name", "category", "severity",
                      "risk_score", "first_seen", "last_seen", "status", "occurrence_count"}
            result["items"] = [
                {key: value for key, value in item.items() if key in fields}
                for item in result["items"]
            ]
        return result
    except Exception:
        logger.error("Erreur lors de la récupération des détections.")
        raise HTTPException(
            status_code=500,
            detail="Erreur interne lors de la récupération des détections.",
        ) from None


@router.post("/run")
async def run_detection(
    request: Request,
    size: int = Query(default=100, ge=1, le=100),
    max_pages: int = Query(default=5, ge=1, le=20),
    overlap_seconds: int = Query(default=300, ge=0, le=86400),
    user: dict = Depends(require("ingest")),
):
    """Exécute un lot borné d'ingestion incrémentale Wazuh."""
    request_id = request.state.request_id
    try:
        request.app.state.ingestion.check(str(user["id"]))
    except HTTPException:
        accounts.audit("ingestion.limited", 429, request_id, user["id"], best_effort=True)
        raise
    accounts.audit("ingestion.started", 202, request_id, user["id"])
    client = None
    status = 500
    try:
        client = IndexerClient()
        result = await IngestionService(client).run(
            size=size, max_pages=max_pages, overlap_seconds=overlap_seconds,
        )
        await run_in_threadpool(soar.automatic, user, request_id, result["persistence_results"])
        for detection in result["detections"]:
            detection.pop("event_details", None)
        status = 200
        return result
    except (IngestionNotReady, SecurityConfigurationError):
        status = 503
        raise HTTPException(
            status_code=503,
            detail="La base n'est pas préparée pour l'ingestion incrémentale.",
        ) from None
    except IngestionConflict:
        status = 409
        raise HTTPException(
            status_code=409,
            detail="Collecte non validée : conflit d'ingestion ou limite de corrélation.",
        ) from None
    except (httpx.HTTPError, InvalidIndexerPage):
        status = 502
        logger.warning("Collecte Indexer interrompue.")
        raise HTTPException(
            status_code=502,
            detail="Erreur de communication avec Wazuh Indexer.",
        ) from None
    except Exception:
        logger.error("Page d'ingestion interrompue avant validation.")
        raise HTTPException(
            status_code=500,
            detail="Erreur interne lors de l'exécution du moteur de détection.",
        ) from None
    finally:
        outcome = {200: "success", 409: "conflict"}.get(status, "error")
        accounts.audit(f"ingestion.{outcome}", status, request_id, user["id"], best_effort=True)
        if client is not None:
            await client.close()
