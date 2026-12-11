from fastapi import APIRouter, Depends, HTTPException, Query
import httpx

from app.core.config import SecurityConfigurationError
from app.core.permissions import require
from app.services.indexer_client import IndexerClient

router = APIRouter(prefix="/api/alerts", tags=["Alerts"], dependencies=[Depends(require("alerts"))])


def display_field(value):
    if isinstance(value, str):
        return value[:512]
    return value if type(value) is int else None


def display_list(value):
    return [item[:128] for item in value[:32] if isinstance(item, str)] if isinstance(value, list) else []


@router.get("/")
async def get_alerts(
    size: int = Query(default=20, ge=1, le=100)
):
    client = None
    try:
        client = IndexerClient()
        result = await client.get_alerts(size=size)

        hits = result.get("hits", {})
        total = hits.get("total", {})
        alerts = hits.get("hits", [])

        if isinstance(total, dict):
            total = total.get("value", 0)

        formatted_alerts = []

        for item in alerts:
            source = item.get("_source", {})
            agent = source.get("agent", {})
            rule = source.get("rule", {})
            mitre = rule.get("mitre", {})
            if not isinstance(mitre, dict):
                mitre = {}

            formatted_alerts.append({
                "timestamp": display_field(source.get("@timestamp")),
                "agent_name": display_field(agent.get("name")),
                "agent_id": display_field(agent.get("id")),
                "rule_id": display_field(rule.get("id")),
                "rule_level": display_field(rule.get("level")),
                "description": display_field(rule.get("description")),
                "groups": display_list(rule.get("groups")),
                "mitre": {key: display_list(mitre[key])
                          for key in ("id", "tactic", "technique") if key in mitre},
            })

        return {
            "total": total if type(total) is int else 0,
            "returned": len(formatted_alerts),
            "alerts": formatted_alerts,
        }

    except SecurityConfigurationError:
        raise
    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Erreur de communication avec Wazuh Indexer."
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Erreur interne lors de la collecte des alertes."
        )

    finally:
        if client is not None:
            await client.close()
