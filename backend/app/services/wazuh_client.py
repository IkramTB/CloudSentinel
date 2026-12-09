import httpx

from app.core.config import (
    WAZUH_API_URL,
    WAZUH_API_USER,
    WAZUH_API_PASSWORD,
    WAZUH_API_VERIFY_SSL,
)


class WazuhClient:
    def __init__(self):
        self.client = httpx.AsyncClient(
            base_url=WAZUH_API_URL,
            verify=WAZUH_API_VERIFY_SSL,
            timeout=20.0,
        )
        self.token = None

    async def authenticate(self):
        response = await self.client.post(
            "/security/user/authenticate",
            params={"raw": "true"},
            auth=(WAZUH_API_USER, WAZUH_API_PASSWORD),
        )

        response.raise_for_status()

        token = response.text.strip()

        if not token or token.startswith("{"):
            raise RuntimeError("Wazuh n'a pas retourné de jeton JWT valide.")

        self.token = token
        return True

    async def request(self, endpoint, params=None):
        if not self.token:
            await self.authenticate()

        response = await self.client.get(
            endpoint,
            params=params,
            headers={"Authorization": f"Bearer {self.token}"},
        )

        if response.status_code == 401:
            await self.authenticate()

            response = await self.client.get(
                endpoint,
                params=params,
                headers={"Authorization": f"Bearer {self.token}"},
            )

        response.raise_for_status()
        return response.json()

    async def get_manager_status(self):
        return await self.request("/manager/status")

    async def get_agents(self):
        return await self.request(
            "/agents",
            params={"limit": 10},
        )

    async def close(self):
        await self.client.aclose()
