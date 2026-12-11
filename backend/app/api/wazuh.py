import httpx
from fastapi import APIRouter, Depends, HTTPException

from app.core.config import SecurityConfigurationError
from app.core.permissions import require
from app.services.wazuh_client import WazuhClient


router = APIRouter(
    prefix="/api/wazuh", tags=["Wazuh"],
    dependencies=[Depends(require("operations"))],
)


async def manager_data(operation):
    client = None
    try:
        client = WazuhClient()
        response = await getattr(client, operation)()
        data = response["data"]
        items = data["affected_items"]
        if not isinstance(items, list):
            raise ValueError("Réponse Manager invalide.")
        if operation == "get_agents":
            approved = {"id", "name", "status", "version"}
        else:
            approved = {"wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-modulesd"}
        total = data.get("total_affected_items")
        return {"data": {"affected_items": [
            {key: value for key, value in item.items()
             if key in approved and isinstance(value, (str, int))}
            for item in items if isinstance(item, dict)
        ], "total_affected_items": total if type(total) is int else len(items)}}
    except SecurityConfigurationError:
        raise
    except (httpx.HTTPError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(502, "Impossible de communiquer avec Wazuh Manager.") from None
    finally:
        if client is not None:
            await client.close()


@router.get("/manager/status")
async def manager_status():
    return await manager_data("get_manager_status")


@router.get("/agents")
async def get_agents():
    return await manager_data("get_agents")
