"""Consultation, calibration contrôlée et évaluation de la télémétrie Cloud."""
from datetime import datetime
from threading import Lock
import httpx
from starlette.concurrency import run_in_threadpool
from app.services.detection_engine import behavior_ml as ml
from app.services.indexer_client import IndexerClient
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, StringConstraints

from app.api.cloud import CloudUser, CloudOperator, read
from app.core.permissions import require
from app.services import accounts, advanced_detection as engine
from app.services.collectors.normalization import Identifier


router = APIRouter(prefix="/api/detections/advanced", tags=["Détection avancée"])
Administrator = Annotated[dict, Depends(require("cloud_calibrate"))]
Scope = Annotated[str, StringConstraints(
    max_length=100, pattern=r"^(authorized_export|synthetic):[0-9]{12}:(global|[a-z]{2}(-[a-z0-9]+)+-[0-9]+)$",
)]
EventId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class IdentityBinding(BaseModel):
    scope: Scope
    principal: Identifier
    agent: Identifier
    username: Identifier
    operator_verified: Literal[True]


class BaselineSpec(BaseModel):
    scope: Scope
    principal: Identifier
    reviewed_benign: Literal[True]
    starts: list[datetime] = Field(min_length=8, max_length=60)


class Evaluation(BaseModel):
    event_id: EventId


def audited(request, user, action, operation, *args):
    status = 500
    request_id = request.state.request_id
    accounts.audit(f"advanced.{action}.started", 202, request_id, user["id"])
    try:
        result = read(operation, *args)
        status = 200
        return result
    except HTTPException as exc:
        status = exc.status_code
        raise
    except engine.MissingObservation:
        status = 404
        raise HTTPException(status, "Événement Cloud inconnu.") from None
    except ValueError:
        status = 422
        raise HTTPException(status, "Référence comportementale invalide.") from None
    finally:
        accounts.audit(f"advanced.{action}.finished", status, request_id, user["id"], best_effort=True)


training = Lock()


@router.get("/ml")
def latest_ml(user: CloudUser):
    return {"run": ml.latest()}


async def history():
    index = IndexerClient()
    try:
        response = await index.client.post(index.SEARCH_ENDPOINT, json={
            "size": 10000, "track_total_hits": True, "sort": [{"@timestamp": "desc"}],
            "_source": ["id", "timestamp", "@timestamp", "agent.id", "rule.id", "rule.level",
                        "data.win.system.eventID", "data.win.eventdata.targetUserName",
                        "data.win.eventdata.subjectUserName"]})
        response.raise_for_status()
        data = response.json()
        if data.get("timed_out") or data["_shards"]["failed"]:
            raise HTTPException(502, "Historique partiel.")
        hits = data["hits"]
        return [h["_source"] for h in hits["hits"]], hits["total"]["value"] > len(hits["hits"])
    finally:
        await index.close()


@router.post("/ml")
async def analyze_ml(request: Request, user: Administrator):
    if not training.acquire(False):
        raise HTTPException(409, "Calcul en cours.")
    status = 500
    rid = request.state.request_id
    try:
        accounts.audit("ml.started", 202, rid, user["id"])
        try:
            events, truncated = await history()
        except (httpx.HTTPError, KeyError, ValueError, RuntimeError, HTTPException):
            status = 502
            raise HTTPException(status, "Historique Wazuh indisponible ou incomplet.") from None
        try:
            report = await run_in_threadpool(ml.evaluate, events, "Wazuh Indexer", truncated)
        except ValueError:
            status = 422
            raise HTTPException(status, "Historique insuffisant ou constant.") from None
        report["request_id"] = rid
        await run_in_threadpool(ml.save, report)
        status = 200
        return {"run": report}
    finally:
        training.release()
        accounts.audit("ml.finished", status, rid, user["id"], best_effort=True)


@router.get("/catalog")
def catalog(user: CloudUser):
    result = {"signatures": [{"service": service, "action": action, "id": rule_id, "name": name}
                           for (service, action), (rule_id, name) in (engine.SIGNATURES | engine.CONTEXTUAL_SIGNATURES).items()] + [
                {
                    "service": "signin",
                    "action": "ConsoleLogin",
                    "id": rule[0],
                    "name": rule[1],
                }
                for rule in (
                    engine.AUTH_FAILURE_SIGNATURE,
                    engine.AUTH_REPEAT_SIGNATURE,
                )
            ] + [
                {
                    "service": "kubernetes",
                    "action": "AccessForbidden",
                    "id": rule[0],
                    "name": rule[1],
                }
                for rule in (
                    engine.KUBE_FAILURE_SIGNATURE,
                    engine.KUBE_REPEAT_SIGNATURE,
                )
            ],
            "correlation": "CS-MULTI-001", "formula_version": "2.0-cloud"}
    for item in result["signatures"]:
        item["mitre"] = engine.mitre_reference(item["id"])
    result["mitre_mapping_version"] = engine.MITRE_MAPPING_VERSION
    return result


@router.get("/assessments")
def assessments(user: CloudUser, limit: int = Query(50, ge=1, le=100),
                offset: int = Query(0, ge=0, le=1_000_000)):
    return {"items": read(engine.list_assessments, limit, offset)}


@router.get("/baselines")
def baselines(user: CloudUser, limit: int = Query(50, ge=1, le=100),
              offset: int = Query(0, ge=0, le=1_000_000)):
    return {"items": read(engine.list_baselines, limit, offset)}


@router.post("/bindings")
def bind(body: IdentityBinding, request: Request, user: Administrator):
    audited(request, user, "bind", engine.bind_identity,
            body.scope, body.principal, body.agent, body.username, user["id"])
    return {"status": "bound"}


@router.post("/baselines")
def calibrate(body: BaselineSpec, request: Request, user: Administrator):
    return audited(request, user, "calibrate", engine.build_baseline, body.scope,
                   body.principal, body.starts, user["id"])


@router.post("/evaluate")
def evaluate(body: Evaluation, request: Request, user: CloudOperator):
    request.app.state.ingestion.check(str(user["id"]))
    return audited(request, user, "evaluate", engine.evaluate, body.event_id)
