from fastapi import APIRouter, HTTPException, Query
import httpx

from app.services.indexer_client import IndexerClient

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("/")
async def get_alerts(
    size: int = Query(default=20, ge=1, le=100)
):
    client = IndexerClient()

    try:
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

            formatted_alerts.append({
                "timestamp": source.get("@timestamp"),
                "agent_name": agent.get("name"),
                "agent_id": agent.get("id"),
                "rule_id": rule.get("id"),
                "rule_level": rule.get("level"),
                "description": rule.get("description"),
                "groups": rule.get("groups", []),
                "mitre": rule.get("mitre", {}),
            })

        return {
            "total": total,
            "returned": len(formatted_alerts),
            "alerts": formatted_alerts,
        }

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
        await client.close()
