"""Execution SOAR approuvee, journalisee et limitee a Moto."""

import json
import logging
from datetime import datetime
from uuid import uuid4

from fastapi import HTTPException

from app.services import incidents, s3_remediation, cspm
from app.services.incident_response import proof_scope
from app.services.playbooks import CATALOG

LOG = logging.getLogger(__name__)
BOOK = "s3-lab-remediation"


def execute(approval_id, user, request_id):
    if user["role"] != "admin":
        raise HTTPException(403, "Administrateur requis.")

    with cspm.exclusive():
        with incidents.connection(True) as db:
            approval = db.execute(
                "SELECT * FROM response_approvals WHERE id=?",
                (approval_id,)
            ).fetchone()

            if approval is None:
                raise HTTPException(404, "Demande inconnue.")

            incident = incidents.visible(
                db, approval["incident_id"], user
            )

            incident_id = incident["id"]
            stamp = incidents.now()

            if approval["playbook"] != BOOK:
                raise HTTPException(409, "Playbook incompatible.")

            if approval["status"] != "APPROVED":
                raise HTTPException(409, "Approbation requise.")

            if (
                approval["decided_by"] is None
                or approval["decided_by"] == approval["requested_by"]
            ):
                raise HTTPException(
                    403, "Approbation independante requise."
                )

            if (
                incident["version"] != approval["incident_version"]
                or incident["status"] not in {
                    "TRIAGED", "IN_PROGRESS", "CONTAINED"
                }
                or datetime.fromisoformat(stamp)
                >= datetime.fromisoformat(approval["expires_at"])
            ):
                raise HTTPException(
                    409, "Approbation perimee ou incident modifie."
                )

            for actor in (user["id"], approval["decided_by"]):
                active = db.execute(
                    "SELECT 1 FROM security_users "
                    "WHERE id=? AND role='admin' AND active=1",
                    (actor,)
                ).fetchone()
                if not active:
                    raise HTTPException(403, "Administrateur inactif.")

            existing = db.execute(
                "SELECT id FROM playbook_runs WHERE approval_id=?",
                (approval_id,)
            ).fetchone()

            if existing:
                raise HTTPException(
                    409, "Une tentative existe deja."
                )

            proposal = json.loads(approval["proposal"])
            playbook = CATALOG[BOOK]

            if (
                playbook.model_dump(mode="json") != proposal["playbook"]
                or proof_scope(db, incident_id, playbook)
                != proposal["scope"]
            ):
                raise HTTPException(
                    409, "Playbook ou preuves modifies."
                )

            remediation = proposal.get("remediation")

            if not remediation:
                raise HTTPException(
                    409, "Configuration approuvee absente."
                )

            target = remediation["target"]
            before = remediation["before"]

            try:
                s3_remediation.validate_target(**target)
                s3_remediation.validate_before(before)
            except s3_remediation.RemediationRefused:
                raise HTTPException(
                    409, "Remediation refusee."
                ) from None

            run_id = uuid4().hex

            intent = {
                "status": "RUNNING",
                "mode": "moto",
                "verified": False,
                "external_actions": None,
                "target": target,
                "before": before,
            }

            db.execute(
                "INSERT INTO playbook_runs VALUES (?,?,?,?,?)",
                (
                    run_id, approval_id, user["id"],
                    stamp, json.dumps(intent)
                )
            )

            incidents.log(
                db, incident_id, user, request_id,
                "remediation.started",
                {"run_id": run_id, "approval_id": approval_id}
            )

        # L'intention est persistante avant toute action externe.
        try:
            result = s3_remediation.execute(
                **target, expected_before=before
            )

            if result.get("verified") is not True:
                raise RuntimeError("Verification incomplete.")

            result["status"] = "SUCCEEDED"

        except Exception as exc:
            LOG.warning(
                "Remediation Moto non confirmee: %s",
                type(exc).__name__
            )

            result = {
                **intent,
                "status": "UNCERTAIN",
                "error_type": type(exc).__name__,
                "manual_review_required": True,
            }

        with incidents.connection(True) as db:
            db.execute(
                "UPDATE playbook_runs SET result=? WHERE id=?",
                (json.dumps(result), run_id)
            )

            incidents.log(
                db, incident_id, user, request_id,
                "remediation.finished",
                {
                    "run_id": run_id,
                    "status": result["status"],
                    "verified": result["verified"],
                }
            )

        return {
            "id": approval_id,
            "run_id": run_id,
            **result,
        }
