from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
from threading import Event, Thread
from starlette.concurrency import run_in_threadpool

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import advanced, alerts, cloud, detections, incidents, security, soc, wazuh
from app.api import intelligence
from app.core import config
from app.core.http_security import RateLimit, RequestSecurityMiddleware
from app.core.security import PasswordCapacityExceeded
from app.services import accounts
from app.services import cspm
from app.services.database import initialize_database
from app.services.operations import Readiness


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.bounded_int("CLOUDSENTINEL_SESSION_SECONDS", 1800, 60, 86400)
    initialize_database()
    app.state.login_global = RateLimit(120, 60, capacity=1)
    app.state.login_clients = RateLimit(12, 60)
    app.state.password_changes = RateLimit(8, 60)
    app.state.ingestion = RateLimit(8, 60)
    app.state.denied_audit = RateLimit(120, 60, capacity=1)
    app.state.readiness = Readiness()
    logger = logging.getLogger("cloudsentinel.http")
    if not logger.hasHandlers():
        logger.addHandler(logging.StreamHandler())
    logger.setLevel(logging.INFO)
    stop = Event()
    scheduler = Thread(target=cspm.worker, args=(stop,), daemon=True, name="cspm-moto")
    scheduler.start()
    try:
        yield
    finally:
        stop.set()
        await run_in_threadpool(scheduler.join)


def create_app():
    expose_docs = config.profile() == "development" and config.flag("CLOUDSENTINEL_DOCS")
    app = FastAPI(
        title="CloudSentinel API",
        description="Cloud monitoring and threat detection platform",
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
    )
    app.include_router(wazuh.router)
    app.include_router(alerts.router)
    app.include_router(detections.router)
    app.include_router(security.router)
    app.include_router(cloud.router)
    app.include_router(advanced.router)
    app.include_router(intelligence.router)
    app.include_router(soc.router)
    app.include_router(incidents.router)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request, exc):
        return JSONResponse({"detail": "Entrée invalide."}, status_code=422)

    @app.exception_handler(accounts.SecurityUnavailable)
    @app.exception_handler(config.SecurityConfigurationError)
    async def unavailable(request, exc):
        return JSONResponse({"detail": "Service indisponible ou non configuré."}, status_code=503)

    @app.exception_handler(accounts.AccountConflict)
    async def conflict(request, exc):
        accounts.audit("admin.conflict", 409, request.state.request_id,
                       getattr(request.state, "user_id", None), best_effort=True)
        return JSONResponse({"detail": "Modification de compte refusée."}, status_code=409)

    @app.exception_handler(PasswordCapacityExceeded)
    async def capacity(request, exc):
        return JSONResponse({"detail": "Capacité temporairement atteinte."}, status_code=429,
                            headers={"Retry-After": "1"})

    @app.get("/")
    def root():
        return {"project": "CloudSentinel", "status": "operational"}

    @app.get("/health")
    @app.get("/health/live")
    def liveness():
        return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}

    @app.get("/health/ready")
    async def readiness(request: Request):
        if await request.app.state.readiness.ready():
            return {"status": "ready"}
        return JSONResponse({"status": "not_ready"}, status_code=503)

    app.add_middleware(RequestSecurityMiddleware)
    origins = config.cors_origins()
    if origins:
        app.add_middleware(
            CORSMiddleware, allow_origins=origins, allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH"],
            allow_headers=["Authorization", "Content-Type"],
        )
    return app


app = create_app()
