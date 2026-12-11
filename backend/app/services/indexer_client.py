
import os
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_FILE)

INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "").rstrip("/")
INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "")
INDEXER_PASSWORD = os.getenv("WAZUH_INDEXER_PASSWORD", "")
INDEXER_VERIFY_SSL = (
    os.getenv("WAZUH_INDEXER_VERIFY_SSL", "false").lower() == "true"
)


class IndexerClient:
    """Client asynchrone pour la recherche des alertes Wazuh."""

    SEARCH_ENDPOINT = "/wazuh-alerts-*/_search"

    def __init__(self):
        if not INDEXER_URL or not INDEXER_USER or not INDEXER_PASSWORD:
            raise ValueError("Configuration Wazuh Indexer incomplète.")

        self.client = httpx.AsyncClient(
            base_url=INDEXER_URL,
            auth=(INDEXER_USER, INDEXER_PASSWORD),
            verify=INDEXER_VERIFY_SSL,
            timeout=30.0,
        )

    async def _search(
        self,
        size: int,
        search_after: list[Any] | None = None,
    ) -> dict:
        if not 1 <= size <= 100:
            raise ValueError("La taille doit être comprise entre 1 et 100.")

        query = {
            "size": size,
            "sort": [
                {"@timestamp": {"order": "desc"}},
                {"_id": {"order": "desc"}},
            ],
            "query": {"match_all": {}},
        }

        if search_after is not None:
            query["search_after"] = search_after

        response = await self.client.post(
            self.SEARCH_ENDPOINT,
            json=query,
        )
        response.raise_for_status()

        return response.json()

    async def get_alerts(self, size: int = 20) -> dict:
        """Compatibilité avec les anciens appels : retourne une seule page."""
        return await self._search(size=size)

    async def fetch_ingestion_page(
        self, *, size: int, lower: str | None, upper: str,
        cursor: list[Any] | None,
    ) -> dict:
        """Récupère une page croissante dans un balayage borné dans le temps."""
        if not 1 <= size <= 100:
            raise ValueError("La taille doit être comprise entre 1 et 100.")
        time_range = {"lte": upper}
        if lower is not None:
            time_range["gte"] = lower
        query = {
            "size": size,
            "sort": [
                {"@timestamp": {"order": "asc", "missing": "_first"}},
                {"_id": {"order": "asc"}},
                {"_index": {"order": "asc"}},
            ],
            "query": {"bool": {"should": [
                {"range": {"@timestamp": time_range}},
                {"bool": {"must_not": {"exists": {"field": "@timestamp"}}}},
            ], "minimum_should_match": 1}},
        }
        if cursor is not None:
            query["search_after"] = cursor
        response = await self.client.post(self.SEARCH_ENDPOINT, json=query)
        response.raise_for_status()
        try:
            return response.json()
        except ValueError:
            raise httpx.DecodingError("Réponse JSON Indexer invalide.") from None

    async def iter_alert_pages(
        self,
        page_size: int = 100,
        max_pages: int | None = None,
    ) -> AsyncIterator[dict]:
        """
        Parcourt les alertes par pages avec search_after.

        max_pages permet de limiter volontairement une collecte.
        Chaque résultat retourné contient la réponse OpenSearch complète.
        """
        if not 1 <= page_size <= 100:
            raise ValueError("page_size doit être compris entre 1 et 100.")

        if max_pages is not None and max_pages < 1:
            raise ValueError("max_pages doit être supérieur ou égal à 1.")

        search_after = None
        page_number = 0

        while True:
            if max_pages is not None and page_number >= max_pages:
                break

            result = await self._search(
                size=page_size,
                search_after=search_after,
            )

            hits = result.get("hits", {}).get("hits", [])

            if not hits:
                break

            yield result
            page_number += 1

            if len(hits) < page_size:
                break

            next_cursor = hits[-1].get("sort")

            if not next_cursor:
                raise RuntimeError(
                    "Pagination interrompue : curseur search_after absent."
                )

            if next_cursor == search_after:
                raise RuntimeError(
                    "Pagination interrompue : curseur search_after inchangé."
                )

            search_after = next_cursor

    async def close(self):
        await self.client.aclose()
