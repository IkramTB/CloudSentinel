from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request

from app.core.permissions import require
from app.services import accounts, intelligence as ti

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


@router.get("")
def indicators(request: Request, user: dict = Depends(require("alerts"))):
    status = 500
    try:
        result = ti.report()
        status = 200
        return result
    finally:
        accounts.audit("ti.read", status, request.state.request_id, user["id"])


@router.post("/{source}")
def update(source: Literal["DROP", "AbuseIPDB"], request: Request,
           user: dict = Depends(require("cloud_calibrate"))):
    rid = request.state.request_id
    accounts.audit("ti."+source+".started", 202, rid, user["id"])
    status = 500
    try:
        state = ti.refresh(source)
        status = {"limited": 429, "unavailable": 502, "disabled": 409}.get(state, 200)
        if status != 200:
            raise HTTPException(status, "Source indisponible ou non autorisée.")
        return {"state": state}
    finally:
        accounts.audit("ti."+source+".finished", status, rid, user["id"], best_effort=True)
