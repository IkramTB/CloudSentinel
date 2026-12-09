from fastapi import APIRouter, HTTPException
import httpx

from app.services.wazuh_client import WazuhClient

router = APIRouter(prefix="/api/wazuh", tags=["Wazuh"])


@router.get("/manager/status")
async def manager_status():
    client = WazuhClient()

    try:
        return await client.get_manager_status()

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Impossible de communiquer avec Wazuh Manager."
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Erreur lors de la récupération du statut Wazuh."
        )

    finally:
        await client.close()


@router.get("/agents")
async def get_agents():
    client = WazuhClient()

    try:
        return await client.get_agents()

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Impossible de récupérer les agents Wazuh."
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Erreur lors de la récupération des agents."
        )

    finally:
        await client.close()
