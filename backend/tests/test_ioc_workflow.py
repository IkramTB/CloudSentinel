from app.services import database
from test_cloud import cloud
from test_cloud_advanced import advanced
from test_incidents import workflow
from test_security import secured, add_user, sign_in
from test_soar import evidence, enrich, offline, REVIEW, BOX


def test_ioc_independent_review(workflow, offline):
    client, admin = workflow
    detection = evidence()
    enrich()
    path = f"{REVIEW}/{detection}"
    assert client.post(path, headers=admin).json()["created"] == 1
    assert client.post(path, headers=admin).json()["duplicates"] == 1
    case = client.get(BOX, headers=admin).json()["items"][0]
    assert case["triage"]["ti_bonus"] == 20
    url = "/api/incidents/" + case["id"]
    for version, status in enumerate(("TRIAGED", "IN_PROGRESS"), 1):
        body = dict(version=version, status=status, reason="Investigation IOC local")
        assert client.post(url+"/transition", headers=admin, json=body).status_code == 200
    body = dict(version=3, playbook="ioc-review", reason="Confirmer la source de l’indicateur")
    proposal = client.post(url+"/playbooks", headers=admin, json=body)
    assert proposal.status_code == 200
    route = "/api/response/approvals/" + proposal.json()["id"]
    add_user(client, "admin", "independent-admin", admin)
    other = sign_in(client, "independent-admin")
    assert client.post(route+"/simulate", headers=admin).status_code == 409
    for headers, code in ((admin, 403), (other, 200)):
        assert client.post(route+"/approve", headers=headers, json={"reason": "Revue IOC"}).status_code == code
    result = client.post(route+"/simulate", headers=admin).json()
    assert result["status"] == "SIMULATED"
    assert result["simulation"]["external_actions"] == 0
    assert client.post(route+"/simulate", headers=admin).status_code == 409
    assert len(client.get("/api/reports/incidents/"+case["id"], headers=admin).json()["incident"]["runs"]) == 1
    with database.get_connection() as db:
        events = [row[0] for row in db.execute(
            "SELECT kind FROM incident_timeline WHERE incident_id=? ORDER BY rowid", (case["id"],))]
        assert events[-3:] == ["approval.requested", "approval.approved", "approval.simulated"]
