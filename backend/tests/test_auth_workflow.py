"""Rejeu synthétique Windows 4625, sans accès à l’Indexer."""
from app.services import database
from app.services.detection_engine.correlation_engine import CorrelationEngine
from app.services.detection_engine.risk_scorer import RiskScorer
from test_cloud import cloud
from test_cloud_advanced import advanced
from test_correlation_engine import create_event
from test_incidents import workflow
from test_security import secured, add_user, sign_in
from test_soar import offline, REVIEW, BOX


def test_auth_simulation_to_closure(workflow, offline):
    client, admin = workflow
    events = [dict(create_event(i, minutes=2), source_event_id=f"auth-{i}") for i in range(5)]
    engine = CorrelationEngine()
    assert not engine.correlate_events(events[:4])
    detection, = engine.correlate_events(events)
    assert detection["rule_id"] == "CS-AUTH-001"
    detection["risk_score"] = RiskScorer().score(detection)["risk_score"]
    assert detection["risk_score"] == 79.5
    saved = database.save_detection(detection, source_events=detection["source_events"])
    path = f"{REVIEW}/{saved['detection_id']}"
    assert client.post(path, headers=admin).json()["created"] == 1
    case = client.get(BOX, headers=admin).json()["items"][0]
    assert case["triage"]["events"] == 5
    url = "/api/incidents/" + case["id"]

    def transition(version, status):
        body = dict(version=version, status=status, reason="Investigation locale et simulation documentées")
        assert client.post(url+"/transition", headers=admin, json=body).status_code == 200

    transition(1, "TRIAGED")
    transition(2, "IN_PROGRESS")
    proposal = dict(version=3, playbook="auth-failures", reason="Analyser les cinq échecs")
    approval = client.post(url+"/playbooks", headers=admin, json=proposal).json()
    route = "/api/response/approvals/" + approval["id"]
    add_user(client, "admin", "auth-reviewer", admin)
    reviewer = sign_in(client, "auth-reviewer")
    for actor, expected in ((admin, 403), (reviewer, 200)):
        assert client.post(route+"/approve", headers=actor, json={"reason": "Revue SOC"}).status_code == expected
    result = client.post(route+"/simulate", headers=admin).json()
    assert result["status"] == "SIMULATED" and result["simulation"]["external_actions"] == 0
    assert client.post(route+"/simulate", headers=admin).status_code == 409
    transition(3, "RESOLVED")
    transition(4, "CLOSED")
    final = client.get("/api/reports/incidents/"+case["id"], headers=admin).json()["incident"]
    assert final["status"] == "CLOSED" and len(final["runs"]) == 1
