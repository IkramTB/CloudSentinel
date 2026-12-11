"""Bornes HTTP, identifiants de requête et télémétrie sans données client."""

from collections import OrderedDict
import json
import logging
import secrets
from threading import Lock
from time import monotonic
from datetime import datetime, timezone

from fastapi import HTTPException
from starlette.responses import JSONResponse


class RateLimit:
    """Fenêtres fixes par clé, mémoire bornée, pour un seul processus."""

    def __init__(self, limit: int, seconds: int, capacity: int = 4096):
        self.limit = limit
        self.seconds = seconds
        self.capacity = capacity
        self.windows: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self.lock = Lock()

    def check(self, key: str):
        now = monotonic()
        with self.lock:
            while self.windows and next(iter(self.windows.values()))[0] <= now:
                self.windows.popitem(last=False)
            end, count = self.windows.get(key, (now + self.seconds, 0))
            if count >= self.limit or (count == 0 and len(self.windows) >= self.capacity):
                raise HTTPException(429, "Limite temporaire atteinte.",
                                    headers={"Retry-After": str(max(1, int(end - now + 1)))})
            self.windows[key] = (end, count + 1)


class RequestSecurityMiddleware:
    """Contrôle le corps réel et n'enregistre ni URL brute, ni en-tête, ni corps."""

    def __init__(self, app, max_body: int = 16384):
        self.app = app
        self.max_body = max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        state = scope.setdefault("state", {})
        state["request_id"] = secrets.token_hex(16)
        started = monotonic()
        status = 500
        response_started = False

        async def secured_send(message):
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                headers = list(message.get("headers", ()))
                headers.extend((
                    (b"x-request-id", state["request_id"].encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                ))
                message = {**message, "headers": headers}
            await send(message)

        try:
            if scope["path"].startswith("/api/") and scope["method"] in {"POST", "PUT", "PATCH"}:
                body = bytearray()
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > self.max_body:
                        return await JSONResponse(
                            {"detail": "Corps de requête trop volumineux."}, status_code=413,
                        )(scope, receive, secured_send)
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break

                original_receive = receive
                consumed = False

                async def replay_body():
                    nonlocal consumed
                    if consumed:
                        return await original_receive()
                    consumed = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}

                receive = replay_body
            await self.app(scope, receive, secured_send)
        except Exception:
            if not response_started:
                await JSONResponse(
                    {"detail": "Erreur interne."}, status_code=500,
                )(scope, receive, secured_send)
            else:
                raise
        finally:
            logger = logging.getLogger("cloudsentinel.http")
            level = logging.ERROR if status >= 500 else logging.INFO
            logger.log(level, json.dumps({
                "utc": datetime.now(timezone.utc).isoformat(),
                "level": logging.getLevelName(level),
                "request_id": state["request_id"],
                "component": "api",
                "event": "request.completed",
                "actor_id": state.get("user_id"),
                "status": status,
                "elapsed_ms": round((monotonic() - started) * 1000, 2),
            }))
