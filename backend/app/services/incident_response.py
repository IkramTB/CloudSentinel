"""Propositions immuables, approbation distincte et simulation sans action externe."""
from datetime import datetime, timedelta
import hashlib
import json
from uuid import uuid4

from fastapi import HTTPException

from app.services import incidents, s3_remediation
from app.services.playbooks import CATALOG


def matches(db, proofs, playbook):
    if playbook.source == "wazuh":
        return [row["id"] for row in proofs["wazuh"] if row["rule_id"] in playbook.selectors]
    if playbook.evidence == "rule":
        return [row["event_id"] for row in proofs["cloud"]
                if (row["assessment"].get("signature") or [""])[0] in playbook.selectors]
    candidate_ids = {finding["id"] for row in proofs["cloud"]
                     for finding in row["assessment"].get("context", {}).get("posture_findings", [])}
    return [row[0] for row in db.execute("""
        SELECT id FROM cloud_findings WHERE status='FAIL'
          AND id IN (SELECT value FROM json_each(?))
          AND control IN (SELECT value FROM json_each(?)) ORDER BY id
    """, (json.dumps(sorted(candidate_ids)), json.dumps(playbook.selectors)))]


def proof_scope(db, incident_id, playbook):
    proofs = incidents.evidence(db, incident_id)

    if playbook.id == "s3-lab-remediation":
        entry = db.execute(
            "SELECT payload FROM incident_timeline "
            "WHERE incident_id=? AND kind='cspm.created'",
            (incident_id,)
        ).fetchone()

        origin = json.loads(entry[0]) if entry else {}
        compatible = []

        if origin.get("control") == "CS-CSPM-S3-01":
            latest = db.execute("""
                SELECT id,status FROM cloud_findings
                WHERE source='moto' AND service='s3'
                AND scope=? AND resource_id=? AND control=?
                ORDER BY observed_at DESC,run_id DESC LIMIT 1
            """, (origin["scope"], origin["resource_id"],
                  origin["control"])).fetchone()

            if (latest and latest["status"] == "FAIL"
                    and latest["id"] == origin["finding_id"]):
                compatible.append(latest["id"])

        digest = hashlib.sha256(
            json.dumps([proofs, origin, compatible],
                       sort_keys=True).encode()
        ).hexdigest()

        return {"incident_id": incident_id,
                "proofs": compatible,
                "evidence_digest": digest}

    if playbook.evidence == "posture":
        entry = db.execute("SELECT payload FROM incident_timeline WHERE incident_id=? AND kind='cspm.created'",
                           (incident_id,)).fetchone()
        if entry:
            origin = json.loads(entry[0])
            latest = db.execute("""SELECT id,status FROM cloud_findings WHERE source='moto'
                AND scope=? AND resource_id=? AND control=? ORDER BY observed_at DESC, run_id DESC LIMIT 1""",
                (origin["scope"], origin["resource_id"], origin["control"])).fetchone()
            if latest and latest["status"] == "FAIL" and latest["id"] == origin["finding_id"]:
                proofs["cloud"].append({"assessment": {"context": {"posture_findings": [{"id": latest["id"]}]}}})
    if playbook.evidence == "context":
        entry = db.execute("SELECT payload FROM incident_timeline WHERE incident_id=? AND kind='soar.created'",
                           (incident_id,)).fetchone()
        context = json.loads(entry[0]) if entry else {}
        compatible = playbook.id in context.get("books", [])
        digest = hashlib.sha256(json.dumps([proofs, context], sort_keys=True).encode()).hexdigest()
        return {"incident_id": incident_id, "proofs": [context["detection"]] if compatible else [],
                "evidence_digest": digest}
    encoded = json.dumps(proofs, sort_keys=True, ensure_ascii=True).encode()
    return {"incident_id": incident_id, "proofs": matches(db, proofs, playbook),
            "evidence_digest": hashlib.sha256(encoded).hexdigest()}


def propose(incident_id, user, request_id, body):
    playbook = CATALOG.get(body.playbook)
    if not playbook:
        raise HTTPException(404, "Playbook inconnu.")
    with incidents.connection(True) as db:
        incident = incidents.visible(db, incident_id, user)
        if incident["version"] != body.version or incident["status"] not in {"TRIAGED","IN_PROGRESS","CONTAINED"}:
            raise HTTPException(409, "Version ou état incompatible.")
        scope = proof_scope(db, incident_id, playbook)
        if not scope["proofs"]:
            raise HTTPException(422, "Aucune preuve compatible.")
        proposal = {"scope": scope,
                    "reason": body.reason, "playbook": playbook.model_dump(mode="json")}
        if playbook.id == "s3-lab-remediation":
            if len(scope["proofs"]) != 1:
                raise HTTPException(422, "Une preuve S3 unique est requise.")

            finding = db.execute("""
                SELECT * FROM cloud_findings
                WHERE id=? AND source='moto'
                AND service='s3'
                AND control='CS-CSPM-S3-01'
                AND status='FAIL'
            """, (scope["proofs"][0],)).fetchone()

            if finding is None:
                raise HTTPException(422, "Preuve Moto incompatible.")

            target = {
                "resource_id": finding["resource_id"],
                "account": finding["account_id"],
                "region": finding["region"],
            }

            try:
                before = s3_remediation.inspect(**target)
            except s3_remediation.RemediationRefused:
                raise HTTPException(
                    409, "Configuration ou cible refusee."
                ) from None
            except Exception:
                raise HTTPException(
                    503, "Inspection Moto indisponible."
                ) from None

            proposal["remediation"] = {
                "target": target,
                "before": before,
            }

        serialized = json.dumps(proposal, sort_keys=True, ensure_ascii=False)
        existing = db.execute("""
            SELECT id,proposal,requested_by FROM response_approvals
            WHERE incident_id=? AND playbook=? AND playbook_version=? AND incident_version=?
        """, (incident_id, playbook.id, playbook.version, body.version)).fetchone()
        if existing:
            if existing["proposal"] != serialized or existing["requested_by"] != user["id"]:
                raise HTTPException(409, "Une proposition existe pour cette version.")
            return {"id": existing["id"], "replayed": True}
        approval_id, stamp = uuid4().hex, incidents.now()
        expires = (datetime.fromisoformat(stamp) + timedelta(hours=1)).isoformat()
        db.execute("""
            INSERT INTO response_approvals(id,incident_id,playbook,playbook_version,requested_by,
              requested_at,expires_at,incident_version,proposal,status)
              VALUES (?,?,?,?,?,?,?,?,?,'PENDING')
        """, (approval_id, incident_id, playbook.id, playbook.version, user["id"],
              stamp, expires, body.version, serialized))
        incidents.log(db, incident_id, user, request_id, "approval.requested", {"id": approval_id})
        return {"id": approval_id, "replayed": False}


def decision(approval_id, user, request_id, action, reason=None):
    with incidents.connection(True) as db:
        approval = db.execute("SELECT * FROM response_approvals WHERE id=?", (approval_id,)).fetchone()
        if approval is None:
            raise HTTPException(404, "Demande inconnue.")
        incident = incidents.visible(db, approval["incident_id"], user)
        stamp = incidents.now()
        if action != "SIMULATED" and (user["role"] != "admin" or approval["requested_by"] == user["id"]):
            raise HTTPException(403, "Décision par un administrateur distinct requise.")
        if incident["version"] != approval["incident_version"] or datetime.fromisoformat(stamp) >= datetime.fromisoformat(approval["expires_at"]):
            raise HTTPException(409, "Demande périmée ou paramètres modifiés.")
        expected = "APPROVED" if action == "SIMULATED" else "PENDING"
        if approval["status"] != expected:
            raise HTTPException(409, "État de la demande incompatible.")
        result = {"id": approval_id, "status": action}
        if action == "SIMULATED":
            if approval["playbook"] == "s3-lab-remediation":
                raise HTTPException(
                    409, "Ce playbook exige une execution dediee."
                )
            proposal = json.loads(approval["proposal"])
            playbook = CATALOG.get(approval["playbook"])
            if (not playbook or playbook.model_dump(mode="json") != proposal["playbook"]
                    or proof_scope(db, incident["id"], playbook) != proposal["scope"]):
                raise HTTPException(409, "Le playbook ou les preuves ont changé.")
            result["simulation"] = {"external_actions": 0, "recommendations": proposal["playbook"]["steps"],
                                    "scope": proposal["scope"]}
            db.execute("INSERT INTO playbook_runs VALUES (?,?,?,?,?)",
                       (uuid4().hex, approval_id, user["id"], stamp, json.dumps(result["simulation"])))
            db.execute("UPDATE response_approvals SET status=? WHERE id=?", (action, approval_id))
        else:
            db.execute("""UPDATE response_approvals SET status=?,decided_by=?,decision_at=?,decision_reason=?
                          WHERE id=?""", (action, user["id"], stamp, reason, approval_id))
        incidents.log(db, incident["id"], user, request_id, "approval." + action.lower(),
                      {"id": approval_id, "reason": reason})
        return result
