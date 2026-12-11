"""Consultation, calibration contrôlée et évaluation de la télémétrie Cloud."""
from datetime import datetime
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


@router.get("/catalog")
def catalog(user: CloudUser):
    return {"signatures": [{"service": service, "action": action, "id": rule_id, "name": name}
                           for (service, action), (rule_id, name) in engine.SIGNATURES.items()],
            "correlation": "CS-MULTI-001", "formula_version": "2.0-cloud"}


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
