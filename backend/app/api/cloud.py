"""Inventaire, posture et télémétrie Cloud sous contrôle d'accès."""
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.core.permissions import require
from app.services import accounts, cloud_store, cspm
from app.services.collectors.base import SOURCES
from app.services.collectors.kubernetes_audit import (
    KubernetesAuditImport,
    kubernetes_batches,
)
from app.services.collectors.inventory import InventoryImport, collect_inventory
from app.services.collectors.localstack import CollectorUnavailable, LocalStackCollector
from app.services.collectors.normalization import (
    Account, AsffImport, CloudTrailImport, Region, cloudtrail_batches, prowler_batches,
)


router = APIRouter(prefix="/api/cloud", tags=["Cloud"])
CloudUser = Annotated[dict, Depends(require("cloud_read"))]
CloudOperator = Annotated[dict, Depends(require("cloud_write"))]
AuditAdmin = Annotated[dict, Depends(require("cloud_calibrate"))]


class Page:
    def __init__(
        self,
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0, le=1_000_000),
        source: str | None = Query(None, max_length=50),
        scope: str | None = Query(None, max_length=120),
        service: str | None = Query(None, max_length=80),
        status: str | None = Query(None, max_length=32),
    ):
        self.filters = dict(limit=limit, offset=offset, source=source, scope=scope,
                            service=service, status=status)


class LocalCollection(BaseModel):
    account_id: Account
    region: Region
    service: Literal["iam", "s3", "ec2"]
    limit: int = Field(default=5, ge=1, le=10)


def read(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except cloud_store.CloudNotReady:
        raise HTTPException(503, "Schéma Cloud indisponible.") from None


def write(request, user, operation, producer):
    request_id = request.state.request_id
    accounts.audit(f"cloud.{operation}.started", 202, request_id, user["id"])
    status = 500
    try:
        with cloud_store.cloud_connection():
            pass
        results = cloud_store.store_batches(producer())
        if any(run["status"] == "error" for run in results):
            status = 502
            raise HTTPException(status, "Collecte indisponible. Voir les exécutions Cloud.")
        status = 200
        return {"runs": results}
    except (cloud_store.CloudNotReady, CollectorUnavailable):
        status = 503
        raise HTTPException(status, "Schéma ou collecteur Cloud indisponible.") from None
    except cloud_store.ObservationConflict:
        status = 409
        raise HTTPException(status, "Conflit entre observations de même identité.") from None
    except ValueError:
        status = 422
        raise HTTPException(status, "Observations Cloud invalides.") from None
    finally:
        accounts.audit(f"cloud.{operation}.finished", status, request_id, user["id"], best_effort=True)


@router.get("/sources")
def sources(user: CloudUser):
    return {"sources": list(SOURCES.values())}


@router.get("/assets")
def assets(user: CloudUser, page: Page = Depends()):
    return {"items": read(cloud_store.list_records, "assets", **page.filters)}


@router.get("/assets/{asset_id}")
def asset(
    asset_id: str, user: CloudUser, limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    result = read(cloud_store.asset_details, asset_id, limit, offset)
    if result is None:
        raise HTTPException(404, "Actif inconnu.")
    return result


@router.get("/findings")
def findings(user: CloudUser, page: Page = Depends()):
    return {"items": read(cloud_store.list_records, "findings", **page.filters)}


@router.get("/posture/summary")
def posture(user: CloudUser, scope: str | None = Query(None, max_length=120)):
    return {"counts": read(cloud_store.posture, scope)}


@router.get("/events")
def events(user: CloudUser, page: Page = Depends()):
    return {"items": read(cloud_store.list_records, "events", **page.filters)}


@router.get("/collectors/status")
def collector_status(user: CloudUser, page: Page = Depends()):
    return {"runs": read(cloud_store.list_records, "runs", **page.filters)}


@router.post("/imports/inventory")
def inventory(body: InventoryImport, request: Request, user: CloudOperator):
    return write(request, user, "inventory", lambda: [collect_inventory(body)])


@router.post("/imports/cloudtrail")
def cloudtrail(body: CloudTrailImport, request: Request, user: CloudOperator):
    return write(request, user, "cloudtrail", lambda: cloudtrail_batches(body))


@router.post("/imports/kubernetes")
def kubernetes_audit(
    body: KubernetesAuditImport,
    request: Request,
    user: CloudOperator,
):
    return write(
        request,
        user,
        "kubernetes",
        lambda: kubernetes_batches(body),
    )


@router.post("/imports/prowler")
def prowler(body: AsffImport, request: Request, user: CloudOperator):
    return write(request, user, "prowler", lambda: prowler_batches(body))


@router.post("/collect/localstack")
def localstack(body: LocalCollection, request: Request, user: CloudOperator):
    request.app.state.ingestion.check(str(user["id"]))
    return write(request, user, "localstack", lambda: [LocalStackCollector().collect(
        account=body.account_id, region=body.region, service=body.service, limit=body.limit,
    )])


@router.post("/collect/moto")
def moto(body: LocalCollection, request: Request, user: CloudOperator):
    request.app.state.ingestion.check(str(user["id"]))
    with cspm.exclusive():
        return write(request, user, "moto", lambda: [LocalStackCollector(simulator="moto").collect(
            account=body.account_id, region=body.region, service=body.service, limit=body.limit,
        )])


class Schedule(BaseModel):
    minutes: int = Field(strict=True, ge=0, le=1440)


@router.get("/audits")
def audits(user: CloudUser):
    return read(cspm.status)


@router.post("/audits/schedule")
def configure(body: Schedule, request: Request, user: AuditAdmin):
    if 0 < body.minutes < 5:
        raise HTTPException(422, "Intervalle minimal de cinq minutes.")
    return read(cspm.configure, user, request.state.request_id, body.minutes)


@router.post("/audits/run")
def run_audit(request: Request, user: AuditAdmin):
    request.app.state.ingestion.check(str(user["id"]))
    return read(cspm.execute, user, request.state.request_id)
