"""Transactions du dossier d'incident et visibilité par ressource."""
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import json
from uuid import uuid4

from fastapi import HTTPException

from app.services import database
from app.services.cloud_store import CloudNotReady
from app.services.soc import rows


TERMINAL = {"CLOSED", "FALSE_POSITIVE"}
TRANSITIONS = {
    "OPEN": {"TRIAGED", "FALSE_POSITIVE"}, "TRIAGED": {"IN_PROGRESS", "FALSE_POSITIVE"},
    "IN_PROGRESS": {"CONTAINED", "RESOLVED", "FALSE_POSITIVE"},
    "CONTAINED": {"IN_PROGRESS", "RESOLVED"}, "RESOLVED": {"CLOSED", "IN_PROGRESS"},
    "CLOSED": {"OPEN"}, "FALSE_POSITIVE": {"OPEN"},
}


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connection(write=False):
    with database.get_connection() as db:
        if db.execute("PRAGMA user_version").fetchone()[0] not in (6, 7):
            raise CloudNotReady()
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def visibility(user):
    return (1 if user["role"] == "admin" else 0, user["id"], user["id"])


def visible(db, incident_id, user):
    record = db.execute("""
        SELECT * FROM incidents WHERE id=? AND (?=1 OR assigned_to=? OR created_by=?)
    """, (incident_id, *visibility(user))).fetchone()
    if record is None:
        raise HTTPException(404, "Incident inconnu.")
    return record


def log(db, incident_id, user, request_id, kind, payload):
    db.execute("""
        INSERT INTO incident_timeline(incident_id,actor_id,at,kind,payload,request_id)
        VALUES (?,?,?,?,?,?)
    """, (incident_id, user["id"], now(), kind, json.dumps(payload, ensure_ascii=False), request_id))


def link(db, incident_id, detection_ids, cloud_ids):
    for table, label, target, identifiers in (
        ("incident_detections", "detection_id", ("detections", "id"), detection_ids),
        ("incident_cloud_assessments", "event_id", ("cloud_assessments", "event_id"), cloud_ids),
    ):
        for value in identifiers:
            if not db.execute(f"SELECT 1 FROM {target[0]} WHERE {target[1]}=?", (value,)).fetchone():
                raise HTTPException(404, "Détection source inconnue.")
            db.execute(f"INSERT INTO {table}(incident_id,{label}) VALUES (?,?) ON CONFLICT DO NOTHING",
                       (incident_id, value))


def create(user, request_id, body, *, automation=None, transaction=None):
    source = body.model_dump()
    key = source.pop("request_key")
    creation = json.dumps(source, ensure_ascii=False, sort_keys=True)
    with (connection(True) if transaction is None else nullcontext(transaction)) as db:
        if automation is not None:
            match = db.execute("SELECT incident_id FROM incident_detections WHERE detection_id=? LIMIT 1",
                               (automation["detection"],)).fetchone()
            if match:
                return {"id": match[0], "replayed": True}
        if key:
            match = db.execute("SELECT id,creation_json FROM incidents WHERE created_by=? AND request_key=?",
                               (user["id"], key)).fetchone()
            if match:
                if match["creation_json"] != creation:
                    raise HTTPException(409, "Clé de création déjà utilisée.")
                return {"id": match["id"], "replayed": True}
        incident_id, date = uuid4().hex, now()
        db.execute("""
            INSERT INTO incidents(id,title,description,category,severity,status,created_by,created_at,
                                  updated_at,version,request_key,creation_json)
            VALUES (?,?,?,?,?,'OPEN',?,?,?,1,?,?)
        """, (incident_id, body.title, body.description, body.category, body.severity,
              user["id"], date, date, key, creation))
        link(db, incident_id, body.detection_ids, body.cloud_ids)
        log(db, incident_id, user, request_id, "created",
            {"detection_ids": body.detection_ids, "cloud_ids": body.cloud_ids})
        if automation is not None:
            log(db, incident_id, user, request_id, "soar.created", automation)
        return {"id": incident_id, "replayed": False}


def list_items(user, limit, offset, status):
    with connection() as db:
        return rows(db, """
            SELECT id,title,severity,status,created_by,assigned_to,updated_at,version
            FROM incidents WHERE (?=1 OR assigned_to=? OR created_by=?)
              AND (? IS NULL OR status=?) ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?
        """, (*visibility(user), status, status, limit, offset))


def evidence(db, incident_id):
    wazuh = rows(db, """
        SELECT d.id,d.rule_id,d.risk_score,d.severity,d.agent_id,d.username,d.mitre_json
        FROM incident_detections i JOIN detections d ON d.id=i.detection_id
        WHERE i.incident_id=? ORDER BY d.id LIMIT 101
    """, (incident_id,))
    events = rows(db, """
        SELECT e.source_event_id,e.event_timestamp,e.detection_id
        FROM incident_detections i JOIN detection_events e ON e.detection_id=i.detection_id
        WHERE i.incident_id=? ORDER BY e.id DESC LIMIT 101
    """, (incident_id,))
    cloud = rows(db, """
        SELECT a.event_id,a.risk_score,a.payload_json,e.scope,e.resource_id,e.event_at
        FROM incident_cloud_assessments i JOIN cloud_assessments a ON a.event_id=i.event_id
        JOIN cloud_events e ON e.id=i.event_id WHERE i.incident_id=? ORDER BY e.event_at DESC,e.id LIMIT 101
    """, (incident_id,))
    for row in cloud:
        row["assessment"] = json.loads(row.pop("payload_json"))
    return {"wazuh": wazuh[:100], "source_events": events[:100], "cloud": cloud[:100],
            "truncated": any(len(items)>100 for items in (wazuh, events, cloud))}


def detail(incident_id, user):
    with connection() as db:
        record = dict(visible(db, incident_id, user))
        record.pop("creation_json")
        record.pop("request_key")
        entry = db.execute("SELECT payload FROM incident_timeline WHERE incident_id=? AND kind='soar.created'",
                           (incident_id,)).fetchone()
        cspm = db.execute("SELECT payload FROM incident_timeline WHERE incident_id=? AND kind='cspm.created'",
                          (incident_id,)).fetchone()
        return {**record, "evidence": evidence(db, incident_id), "cspm": json.loads(cspm[0]) if cspm else None,
                "triage": json.loads(entry[0]) if entry else None}


def history(incident_id, user, collection, limit, offset):
    table = {"notes": "incident_notes", "timeline": "incident_timeline",
             "approvals": "response_approvals", "runs": "playbook_runs"}[collection]
    with connection() as db:
        visible(db, incident_id, user)
        if collection == "runs":
            return rows(db, """
                SELECT r.* FROM playbook_runs r JOIN response_approvals a ON a.id=r.approval_id
                WHERE a.incident_id=? ORDER BY r.at DESC,r.id DESC LIMIT ? OFFSET ?
            """, (incident_id, limit, offset))
        if collection == "approvals":
            result = rows(db, """
                SELECT a.*,
                EXISTS(SELECT 1 FROM playbook_runs r
                       WHERE r.approval_id=a.id) AS has_run
                FROM response_approvals a WHERE incident_id=?
                ORDER BY requested_at DESC,id DESC LIMIT ? OFFSET ?
            """, (incident_id, limit, offset))
            stamp = datetime.fromisoformat(now())
            for entry in result:
                if not entry["has_run"] and entry["status"] in ("PENDING", "APPROVED") and datetime.fromisoformat(entry["expires_at"]) <= stamp:
                    entry["status"] = "EXPIRED"
            return result
        return rows(db, f"SELECT * FROM {table} WHERE incident_id=? ORDER BY rowid DESC LIMIT ? OFFSET ?",
                    (incident_id, limit, offset))


def change(incident_id, user, request_id, action, body):
    with connection(True) as db:
        old = visible(db, incident_id, user)

        running = db.execute("""
            SELECT 1 FROM playbook_runs r
            JOIN response_approvals a ON a.id=r.approval_id
            WHERE a.incident_id=?
            AND json_extract(r.result,'$.status')='RUNNING'
        """, (incident_id,)).fetchone()

        if running:
            raise HTTPException(409, "Remediation en cours.")

        if old["version"] != body.version:
            raise HTTPException(409, "Version d'incident périmée.")
        if old["status"] in TERMINAL and action != "transition":
            raise HTTPException(409, "Incident clos.")
        changes = {}
        payload = {}
        if action == "assign":
            if user["role"] != "admin":
                raise HTTPException(403, "Attribution réservée à l'administration.")
            if not db.execute("SELECT 1 FROM security_users WHERE id=? AND role='analyst' AND active=1",
                              (body.assignee,)).fetchone():
                raise HTTPException(422, "Analyste actif requis.")
            changes["assigned_to"] = body.assignee
            payload = {"previous": old["assigned_to"], "next": body.assignee, "reason": body.reason}
        elif action == "transition":
            if body.status not in TRANSITIONS[old["status"]]:
                raise HTTPException(409, "Transition interdite.")
            if (body.status in TERMINAL or old["status"] in TERMINAL) and user["role"] != "admin":
                raise HTTPException(403, "Clôture et réouverture réservées à l'administration.")
            changes["status"] = body.status
            if body.status in ("RESOLVED", "FALSE_POSITIVE"):
                changes.update(resolved_at=now(), conclusion=body.reason)
            if body.status in TERMINAL:
                changes["closed_at"] = now()
            if body.status in ("OPEN", "IN_PROGRESS"):
                changes.update(closed_at=None, resolved_at=None, conclusion=None)
            payload = {"previous": old["status"], "next": body.status, "reason": body.reason}
        elif action == "notes":
            note = db.execute("""
                INSERT INTO incident_notes(incident_id,actor_id,at,kind,content) VALUES (?,?,?,?,?)
            """, (incident_id, user["id"], now(), body.kind, body.content))
            payload = {"note_id": note.lastrowid}
        elif action == "detections":
            link(db, incident_id, body.detection_ids, body.cloud_ids)
            payload = {"detection_ids": body.detection_ids, "cloud_ids": body.cloud_ids, "reason": body.reason}
        elif action == "edit":
            changes = {"title": body.title, "description": body.description, "severity": body.severity}
            payload = {"previous": {key: old[key] for key in changes}, "next": changes.copy()}
        changes.update(updated_at=now(), version=old["version"]+1)
        db.execute(f"UPDATE incidents SET {', '.join(key+'=?' for key in changes)} WHERE id=?",
                   (*changes.values(), incident_id))
        cancelled = db.execute("""
            UPDATE response_approvals SET status='CANCELLED'
            WHERE incident_id=? AND status IN ('PENDING','APPROVED')
            AND NOT EXISTS (
                SELECT 1 FROM playbook_runs r
                WHERE r.approval_id=response_approvals.id
            )
        """, (incident_id,)).rowcount
        if cancelled:
            payload["cancelled_approvals"] = cancelled
        log(db, incident_id, user, request_id, action, payload)
        return {"id": incident_id, "version": changes["version"]}


def indicators(user):
    with connection() as db:
        condition = "(?=1 OR assigned_to=? OR created_by=?)"
        params = visibility(user)
        return {
            "status": rows(db, f"SELECT status,count(*) AS count FROM incidents WHERE {condition} GROUP BY status", params),
            "severity": rows(db, f"SELECT severity,count(*) AS count FROM incidents WHERE {condition} GROUP BY severity", params),
            "approvals": rows(db, f"""SELECT a.status,count(*) AS count FROM response_approvals a
                JOIN incidents i ON i.id=a.incident_id WHERE {condition} GROUP BY a.status""", params),
        }
