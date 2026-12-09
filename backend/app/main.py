
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI

from app.api.wazuh import router as wazuh_router
from app.api.alerts import router as alerts_router
from app.api.detections import router as detections_router
from app.services.database import initialize_database


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialisation de la base au démarrage
    initialize_database()

    print("CloudSentinel: SQLite database initialized.")

    yield

    print("CloudSentinel: API shutdown.")


app = FastAPI(
    title="CloudSentinel API",
    description="Cloud monitoring and threat detection platform",
    version="1.0.0",
    lifespan=lifespan
)

app.include_router(wazuh_router)
app.include_router(alerts_router)
app.include_router(detections_router)


@app.get("/")
def root():
    return {
        "project": "CloudSentinel",
        "message": "CloudSentinel API is running",
        "status": "operational"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
