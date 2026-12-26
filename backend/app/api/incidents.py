"""API d'investigation et de simulation contrôlée."""
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.cloud import read
from app.core.permissions import require
from app.services import accounts, incident_response, incidents, soar
from app.services.playbooks import CATALOG

router = APIRouter(prefix="/api", tags=["Incidents et réponse simulée"])
Operator = Annotated[dict, Depends(require("cloud_read"))]
Administrator = Annotated[dict, Depends(require("users"))]
Identifier = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
CloudId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=140)]
Positive = Annotated[int, Field(ge=1, le=2**63-1)]
Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["OPEN", "TRIAGED", "IN_PROGRESS", "CONTAINED", "RESOLVED", "CLOSED", "FALSE_POSITIVE"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Evidence(Input):
    detection_ids: list[Positive] = Field(default_factory=list, max_length=30)
    cloud_ids: list[CloudId] = Field(default_factory=list, max_length=30)


class Create(Evidence):
    title: Title
    description: Text
    severity: Severity
    category: Title
    request_key: Title | None = None


class Mutation(Input):
    version: Positive


class Edit(Mutation):
    title: Title
    description: Text
    severity: Severity


class Link(Mutation, Evidence):
    reason: Text


class Assignment(Mutation):
    assignee: Positive
    reason: Text


class Transition(Mutation):
    status: Status
    reason: Text


class Note(Mutation):
    kind: Literal["observation", "hypothesis", "conclusion", "recommendation", "correction"]
    content: Text


class Proposal(Mutation):
    playbook: Title
    reason: Text


class Decision(Input):
    reason: Text


class Page:
    def __init__(self, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=10000)):
        self.limit, self.offset = limit, offset


def change(identifier, user, request, operation, body):
    return read(incidents.change, identifier, user, request.state.request_id, operation, body)


class Receipt(Input):
    seen: bool = Field(strict=True)


@router.get("/soar/inbox")
def inbox(user: Administrator, offset: int = Query(0, ge=0)):
    return read(soar.inbox, user, offset)


@router.post("/soar/inbox/{identifier}")
def mark(identifier: Identifier, body: Receipt, request: Request, user: Administrator):
    result = read(soar.mark, user, identifier, body.seen)
    accounts.audit("soar.read" if body.seen else "soar.unread", 200, request.state.request_id, user["id"])
    return result


@router.post("/soar/review/{detection_id}")
def review_one(detection_id: Positive, request: Request, user: Administrator):
    """Réévaluer une seule détection ouverte, sans courriel ni action externe."""
    rid = request.state.request_id
    request.app.state.ingestion.check(str(user["id"]))
    event = f"soar.target.{detection_id}"
    accounts.audit(event + ".started", 202, rid, user["id"])
    status = 500
    try:
        result = read(soar.process, user, rid, ids=[detection_id], allow_email=False)
        status = 200
        return result
    finally:
        accounts.audit(event + ".finished", status, rid, user["id"])


@router.post("/soar/review")
def review(request: Request, user: Administrator):
    rid = request.state.request_id
    request.app.state.ingestion.check(str(user["id"]))
    accounts.audit("soar.review.started", 202, rid, user["id"])
    status = 500
    try:
        result = read(soar.process, user, rid)
        status = 200
        return result
    finally:
        accounts.audit("soar.review.finished", status, rid, user["id"], best_effort=True)


@router.get("/incidents")
def list_incidents(user: Operator, page: Page = Depends(), status: Status | None = None):
    return {"items": read(incidents.list_items, user, page.limit, page.offset, status)}


@router.post("/incidents", status_code=201)
def create(body: Create, request: Request, user: Operator):
    return read(incidents.create, user, request.state.request_id, body)


@router.get("/incidents/{identifier}")
def detail(identifier: Identifier, user: Operator):
    return read(incidents.detail, identifier, user)


@router.patch("/incidents/{identifier}")
def edit(identifier: Identifier, body: Edit, request: Request, user: Operator):
    return change(identifier, user, request, "edit", body)


@router.post("/incidents/{identifier}/assign")
def assign(identifier: Identifier, body: Assignment, request: Request, user: Administrator):
    return change(identifier, user, request, "assign", body)


@router.post("/incidents/{identifier}/transition")
def transition(identifier: Identifier, body: Transition, request: Request, user: Operator):
    return change(identifier, user, request, "transition", body)


@router.post("/incidents/{identifier}/detections")
def link(identifier: Identifier, body: Link, request: Request, user: Operator):
    if not (body.detection_ids or body.cloud_ids):
        raise HTTPException(422, "Au moins une preuve est requise.")
    return change(identifier, user, request, "detections", body)


@router.post("/incidents/{identifier}/notes")
def note(identifier: Identifier, body: Note, request: Request, user: Operator):
    return change(identifier, user, request, "notes", body)


@router.get("/incidents/{identifier}/{collection}")
def history(identifier: Identifier, collection: Literal["notes", "timeline"],
            user: Operator, page: Page = Depends()):
    return {"items": read(incidents.history, identifier, user, collection, page.limit, page.offset)}


@router.get("/playbooks")
def catalog(user: Operator):
    return {"items": list(CATALOG.values())}


@router.get("/playbooks/{identifier}")
def playbook(identifier: str, user: Operator):
    match = CATALOG.get(identifier)
    if match is None:
        raise HTTPException(404, "Playbook inconnu.")
    return match


@router.post("/incidents/{identifier}/playbooks")
def propose(identifier: Identifier, body: Proposal, request: Request, user: Operator):
    return read(incident_response.propose, identifier, user, request.state.request_id, body)


@router.get("/response/{collection}")
def response_history(collection: Literal["approvals", "runs"], incident_id: Identifier,
                     user: Operator, page: Page = Depends()):
    return {"items": read(incidents.history, incident_id, user, collection, page.limit, page.offset)}


@router.post("/response/approvals/{identifier}/approve")
def approve(identifier: Identifier, body: Decision, request: Request, user: Administrator):
    return read(incident_response.decision, identifier, user, request.state.request_id, "APPROVED", body.reason)


@router.post("/response/approvals/{identifier}/reject")
def reject(identifier: Identifier, body: Decision, request: Request, user: Administrator):
    return read(incident_response.decision, identifier, user, request.state.request_id, "REJECTED", body.reason)


@router.post("/response/approvals/{identifier}/simulate")
def simulate(identifier: Identifier, request: Request, user: Operator):
    return read(incident_response.decision, identifier, user, request.state.request_id, "SIMULATED")


@router.post("/response/approvals/{identifier}/execute")
def execute_remediation(
    identifier: Identifier,
    request: Request,
    user: Administrator
):
    from app.services import remediation_response

    return read(
        remediation_response.execute,
        identifier,
        user,
        request.state.request_id
    )


@router.get("/dashboard/incidents")
def indicators(user: Operator):
    return read(incidents.indicators, user)


@router.get("/reports/incidents/{identifier}")
def report(identifier: Identifier, request: Request, user: Operator):
    report = read(incidents.detail, identifier, user)
    for collection in ("notes", "timeline", "approvals", "runs"):
        report[collection] = read(incidents.history, identifier, user, collection, 100, 0)
    accounts.audit("report.incident", 200, request.state.request_id, user["id"])
    return {"version": 1, "generated_at": incidents.now(), "limit_per_collection": 100, "incident": report}
