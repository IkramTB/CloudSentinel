import logging

import httpx
from fastapi import APIRouter, HTTPException, Query

from app.services.database import list_detections
from app.services.indexer_client import IndexerClient
from app.services.ingestion_service import IngestionService, InvalidIndexerPage
from app.services.ingestion_store import IngestionConflict, IngestionNotReady


router = APIRouter(prefix="/api/detections", tags=["Detection Engine"])
logger = logging.getLogger(__name__)


@router.get("/")
def get_detections(
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = None,
):
    """Retourne les détections enregistrées dans la base de données."""
    try:
        return list_detections(limit=limit, offset=offset, status=status)
    except Exception:
        logger.error("Erreur lors de la récupération des détections.")
        raise HTTPException(
            status_code=500,
            detail="Erreur interne lors de la récupération des détections.",
        ) from None


@router.post("/run")
async def run_detection(
    size: int = Query(default=100, ge=1, le=100),
    max_pages: int = Query(default=5, ge=1, le=20),
    overlap_seconds: int = Query(default=300, ge=0, le=86400),
):
    """Exécute un lot borné d'ingestion incrémentale Wazuh."""
    client = None
    try:
        client = IndexerClient()
        return await IngestionService(client).run(
            size=size, max_pages=max_pages, overlap_seconds=overlap_seconds,
        )
    except IngestionNotReady:
        raise HTTPException(
            status_code=503,
            detail="La base n'est pas préparée pour l'ingestion incrémentale.",
        ) from None
    except IngestionConflict:
        raise HTTPException(
            status_code=409,
            detail="Collecte non validée : conflit d'ingestion ou limite de corrélation.",
        ) from None
    except (httpx.HTTPError, InvalidIndexerPage):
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
        if client is not None:
            await client.close()
