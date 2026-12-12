from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest

from app.services import database, incident_schema
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.detection_engine.risk_scorer import RiskScorer
from app.api.incidents import Create, Transition
from fastapi import HTTPException
from app.services import incidents
from test_cloud_advanced import advanced
from test_cloud import cloud
from test_security import secured, add_user, sign_in
from test_rule_engine import create_event


@pytest.fixture
def workflow(advanced):
    incident_schema.migrate(database.DATABASE_PATH)
    incident_schema.migrate(database.DATABASE_PATH)
    return advanced


def fixture_detection():
    rules = RuleEngine().evaluate_event(create_event("registry_fim", "fim", "751", "deleted"))
    assert rules[0]["rule_id"] == "CS-FIM-001"
    item = rules[0]
    item["risk_score"] = RiskScorer().score(item)["risk_score"]
    saved = database.save_detection({
        **item, "fingerprint": "incident-fixture", "first_seen": "2026-01-01T00:00:00Z",
        "last_seen": "2026-01-01T00:00:00Z",
    }, source_event_ids=["incident-source"])
    return saved["detection_id"]


def data(**extra):
    return dict(title="Fixture SOC", description="Scénario synthétique", severity="medium",
                category="registry", **extra)


def test_e2e(workflow):
    client, admin = workflow
    analyst_id = add_user(client, "analyst", "incident-analyst", admin)["id"]
    add_user(client, "analyst", "outside-analyst", admin)
    analyst = sign_in(client, "incident-analyst")
    outside = sign_in(client, "outside-analyst")
    detection_id = fixture_detection()
    body = data(detection_ids=[detection_id], request_key="fixture-incident")
    response = client.post("/api/incidents", headers=admin, json=body)
    assert response.status_code == 201
    incident = response.json()["id"]
    assert client.post("/api/incidents", headers=admin, json=body).json()["replayed"]
    url = "/api/incidents/" + incident
    assert client.get(url, headers=outside).status_code == 404
    assert client.get("/api/reports/incidents/"+incident, headers=outside).status_code == 404
    assert client.post(url+"/assign", headers=admin, json={"version": 1, "assignee": analyst_id, "reason": "SOC"}).status_code == 200
    assert client.post(url+"/transition", headers=analyst, json={"version": 1, "status": "TRIAGED", "reason": "Retard"}).status_code == 409
    assert client.get(url, headers=analyst).json()["evidence"]["source_events"][0]["source_event_id"] == "incident-source"
    for version, state in ((2, "TRIAGED"), (3, "IN_PROGRESS")):
        assert client.post(url+"/transition", headers=analyst, json={"version": version, "status": state, "reason": "Examen"}).status_code == 200
    assert client.post(url+"/notes", headers=analyst, json={"version": 4, "kind": "observation", "content": "Contexte en cours de vérification"}).status_code == 200
    proposal = client.post(url+"/playbooks", headers=analyst,
                           json={"version": 5, "playbook": "windows-registry", "reason": "Vérification FIM"})
    assert proposal.status_code == 200
    response_url = "/api/response/approvals/" + proposal.json()["id"]
    assert client.post(response_url+"/simulate", headers=analyst).status_code == 409
    assert client.post(response_url+"/approve", headers=analyst, json={"reason": "décision"}).status_code == 403
    assert client.post(response_url+"/approve", headers=admin, json={"reason": "Approuvé sur copie"}).status_code == 200
    assert client.post(response_url+"/simulate", headers=outside).status_code == 404
    assert client.post(response_url+"/simulate", headers=analyst).json()["simulation"]["external_actions"] == 0
    assert client.post(response_url+"/simulate", headers=analyst).status_code == 409
    for version, state, headers in ((5, "RESOLVED", analyst), (6, "CLOSED", admin)):
        assert client.post(url+"/transition", headers=headers,
                           json={"version": version, "status": state, "reason": "Remédiation proposée et conclusion documentées"}).status_code == 200
    report = client.get("/api/reports/incidents/"+incident, headers=admin).json()["incident"]
    assert report["status"] == "CLOSED"
    assert len(report["runs"]) == 1 and report["notes"][0]["kind"] == "observation"
    assert client.get("/api/dashboard/incidents", headers=analyst).json()["status"] == [{"status": "CLOSED", "count": 1}]
    with pytest.raises(sqlite3.IntegrityError), database.get_connection() as db:
        db.execute("DELETE FROM detections WHERE id=?", (detection_id,))


def test_invalidated_approval_and_unknown_detection(workflow):
    client, admin = workflow
    assert client.post("/api/incidents", headers=admin, json=data(detection_ids=[123])).status_code == 404
    detection_id = fixture_detection()
    approver_id = add_user(client, "admin", "approver-test", admin)["id"]
    assert approver_id > 0
    approver = sign_in(client, "approver-test")
    incident = client.post("/api/incidents", headers=admin, json=data(detection_ids=[detection_id])).json()["id"]
    url = "/api/incidents/" + incident
    assert client.post(url+"/transition", headers=admin, json={"version":1,"status":"CLOSED","reason":"Non valide"}).status_code == 409
    assert client.post(url+"/transition", headers=admin, json={"version":1,"status":"TRIAGED","reason":"Examen"}).status_code == 200
    prop = client.post(url+"/playbooks", headers=admin, json={"version":2,"playbook":"windows-registry","reason":"Contrôle"}).json()
    route = "/api/response/approvals/"+prop["id"]
    assert client.post(route+"/approve", headers=admin, json={"reason":"Auto-approbation"}).status_code == 403
    assert client.post(route+"/approve", headers=approver, json={"reason":"Contrôle indépendant"}).status_code == 200
    with database.get_connection() as db:
        db.execute("UPDATE detections SET risk_score=risk_score+1 WHERE id=?", (detection_id,))
    assert client.post(route+"/simulate", headers=admin).status_code == 409
    assert client.get("/api/response/runs", headers=admin, params={"incident_id":incident}).json()["items"] == []
    assert client.post(url+"/notes", headers=admin, json={"version":2,"kind":"correction","content":"Preuve amendée"}).status_code == 200
    assert client.post(route+"/simulate", headers=admin).status_code == 409


def test_concurrent_idempotent_creation(workflow):
    body = Create(**data(request_key="racing"))
    user = {"id": 1, "role": "admin"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(lambda _: incidents.create(user, "test", body), range(2))
    assert first["id"] == second["id"]
    assert first["replayed"] != second["replayed"]
    transition = Transition(version=1, status="TRIAGED", reason="Double demande")

    def change(_):
        try:
            incidents.change(first["id"], user, "test", "transition", transition)
        except HTTPException as exc:
            return exc.status_code
        return 200

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(change, range(2))) == [200, 409]
    assert incidents.detail(first["id"], user)["version"] == 2


def test_v5_incidents_unavailable(advanced):
    client, admin = advanced
    assert client.get("/api/incidents", headers=admin).status_code == 503


def test_reject_expiry_and_reopening(workflow):
    client, admin = workflow
    add_user(client, "admin", "review-admin", admin)
    reviewer = sign_in(client, "review-admin")
    incident = client.post("/api/incidents", headers=admin,
                           json=data(detection_ids=[fixture_detection()])).json()["id"]
    url = "/api/incidents/" + incident

    def transition(version, state):
        return client.post(url+"/transition", headers=admin,
                           json={"version":version,"status":state,"reason":"Exercice de validation"})

    def propose(version):
        response = client.post(url+"/playbooks", headers=admin,
                               json={"version":version,"playbook":"windows-registry","reason":"Contrôle"})
        assert response.status_code == 200
        return response.json()["id"]

    assert transition(1,"TRIAGED").status_code == 200
    rejected = propose(2)
    approval = "/api/response/approvals/"
    assert client.post(approval+rejected+"/reject", headers=reviewer, json={"reason":"Preuve insuffisante"}).status_code == 200
    assert client.post(approval+rejected+"/simulate", headers=admin).status_code == 409
    assert transition(2,"IN_PROGRESS").status_code == 200
    expired = propose(3)
    with database.get_connection() as db:
        db.execute("UPDATE response_approvals SET expires_at=? WHERE id=?", ("2025-01-01T00:00:00+00:00", expired))
    assert client.post(approval+expired+"/approve", headers=reviewer, json={"reason":"Trop tard"}).status_code == 409
    assert client.get("/api/response/approvals", headers=admin, params={"incident_id":incident}).json()["items"][0]["status"] == "EXPIRED"
    assert transition(3,"FALSE_POSITIVE").status_code == 200
    assert transition(4,"OPEN").status_code == 200
    reopened = client.get(url, headers=admin).json()
    assert reopened["status"] == "OPEN" and reopened["closed_at"] is None


def test_migration_rejects_v4_and_preserves_schema(cloud):
    with pytest.raises(ValueError, match="v5"):
        incident_schema.migrate(database.DATABASE_PATH)
    with database.get_connection() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
        assert connection.execute("SELECT count(*) FROM sqlite_master WHERE name='incidents'").fetchone()[0] == 0
