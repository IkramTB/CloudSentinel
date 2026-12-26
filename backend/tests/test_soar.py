import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from app.services import database, intelligence, soar
from app.services.detection_engine import behavior_ml
from test_incidents import fixture_detection, workflow
from test_cloud_advanced import advanced
from test_cloud import cloud
from test_security import secured, add_user, sign_in
from test_ingestion_service import FakeIndexer, alert

BOX = "/api/soar/inbox"
REVIEW = "/api/soar/review"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.delenv("SOAR_EMAIL", raising=False)


def evidence(score=45):
    ident = fixture_detection()
    with database.get_connection() as db:
        db.execute("UPDATE detections SET risk_score=?, agent_id='001',status='open' WHERE id=?", (score, ident))
    intelligence.observe([{"_id":"incident-source","_source":{"data":{"srcip":"192.0.2.8"}}}])
    return ident


def enrich():
    behavior_ml.save(dict(id="controlled", source="Wazuh Indexer", threshold=.6, windows=[
        dict(agent="001", hour="2026-01-01T00:00:00+00:00", score=.8, fingerprint="controlled")]))
    database.DATABASE_PATH.with_suffix(".ioc.json").write_text(json.dumps([
        dict(kind="ip", value="192.0.2.8", status="malicious", expires=int(time.time())+600)]))


def test_targeted_review_only_one_no_email(workflow, monkeypatch):
    c, admin = workflow
    ident = evidence(80)
    with database.get_connection() as db:
        db.execute("""INSERT INTO detections(fingerprint,rule_id,rule_name,severity,risk_score,
            status,occurrence_count,first_seen,last_seen)
            SELECT 'other',rule_id,rule_name,severity,risk_score,status,occurrence_count,
            first_seen,last_seen FROM detections WHERE id=?""", (ident,))
    monkeypatch.setattr(soar, "notify", lambda *args: pytest.fail("external notification"))
    path = f"{REVIEW}/{ident}"
    assert c.post(path).status_code == 401
    add_user(c, "analyst", "target-analyst", admin)
    assert c.post(path, headers=sign_in(c, "target-analyst")).status_code == 403
    assert c.post(REVIEW+"/0", headers=admin).status_code == 422
    for n in (1, 0):
        result = c.post(path, headers=admin)
        assert result.json() == {"examined": 1, "created": n, "duplicates": 1-n}
    assert c.get(BOX, headers=admin).json()["unread"] == 1
    with database.get_connection() as db:
        assert db.execute("SELECT count(*) FROM security_audit WHERE event=? AND status=200",
                          (f"soar.target.{ident}.finished",)).fetchone()[0] == 2


@pytest.mark.parametrize("count,score", [(6,81), (8,83.5)])
def test_reconstructed_detail(workflow, count, score):
    c, admin = workflow
    ident = fixture_detection()
    with database.get_connection() as db:
        db.execute("""UPDATE detections SET rule_id='CS-AUTH-001',severity='high',
            message='Description test',risk_score=?,occurrence_count=? WHERE id=?""", (score,count,ident))
    path = f"/api/detections/{ident}"
    item = c.get(path, headers=admin).json()
    assert item["description"] == "Description test"
    assert item["factors"] is None and item["score_version"] is None
    assert item["reconstructed_risk"]["risk_score"] == item["risk_score"] == score
    with database.get_connection() as db:
        db.execute("UPDATE detections SET risk_score=42 WHERE id=?", (ident,))
    item = c.get(path, headers=admin).json()
    assert item["risk_score"] == 42 and item["reconstructed_risk"] is None


def test_context_gates_and_simulation(workflow):
    c, admin = workflow
    ident = evidence()
    assert c.post(REVIEW,headers=admin).json()["created"] == 0
    enrich()
    assert c.post(REVIEW,headers=admin).json()["created"] == 1
    assert c.post(REVIEW,headers=admin).json()["duplicates"] == 1
    item = c.get(BOX,headers=admin).json()["items"][0]
    x = item["triage"]
    assert (x["detection"],x["score"],x["ml_bonus"],x["ti_bonus"]) == (ident,75,10,20)
    url = "/api/incidents/"+item["id"]
    assert c.post(url+"/transition",headers=admin,json=dict(version=1,status="TRIAGED",reason="Revue")).status_code == 200
    add_user(c,"admin","second-admin",admin)
    other = sign_in(c,"second-admin")
    for book in ("ioc-review","ml-review"):
        prop = c.post(url+"/playbooks",headers=admin,json=dict(version=2,playbook=book,reason="Simulation"))
        route = "/api/response/approvals/"+prop.json()["id"]
        assert c.post(route+"/approve",headers=admin,json={"reason":"Auto"}).status_code == 403
        action = "approve" if book == "ioc-review" else "reject"
        assert c.post(route+"/"+action,headers=other,json={"reason":"Revue distincte"}).status_code == 200
        res = c.post(route+"/simulate",headers=admin)
        if action == "approve":
            assert res.json()["simulation"]["external_actions"] == 0
        else:
            assert res.status_code == 409


def test_inbox_roles_and_receipts(workflow):
    c, admin = workflow
    evidence(90)
    for role in ("observer","analyst"):
        add_user(c,role,role+"-soar",admin)
        h = sign_in(c,role+"-soar")
        assert c.get(BOX,headers=h).status_code == 403
        assert c.post(REVIEW,headers=h).status_code == 403
    assert c.get(BOX).status_code == 401
    c.post(REVIEW,headers=admin)
    item = c.get(BOX,headers=admin).json()["items"][0]
    assert item["severity"] == "critical" and item["triage"]["ti_bonus"] == 0
    path = BOX+"/"+item["id"]
    assert c.post(path,headers=h,json={"seen":True}).status_code == 403
    add_user(c,"admin","admin-next",admin)
    other = sign_in(c,"admin-next")
    for seen in (True,True,False):
        assert c.post(path,headers=admin,json={"seen":seen}).status_code == 200
        assert c.get(BOX,headers=admin).json()["unread"] == int(not seen)
        assert c.get(BOX,headers=other).json()["unread"] == 1


def test_concurrent_trigger(workflow):
    ident = evidence(75)
    def execute(_):
        return soar.automatic({"id":1,"role":"admin"}, "test", [{"saved":True,"detection_id":ident}])
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(execute, range(2)))
    assert sorted(x["created"] for x in results) == [0,1]


def test_ml_scope(workflow):
    evidence(55)
    enrich()
    windows, _ = soar.context()
    row = dict(id=1,rule_id="CS-FIM-001",agent_id="001",risk_score=55)
    events = [{"event_timestamp":"2026-01-01T01:05:00+01:00"}]
    x = soar.assess(row, events, windows, {})
    assert x["score"] == 65 and not x["eligible"]
    row["agent_id"] = "002"
    assert soar.assess(row, events, windows, {})["ml_bonus"] == 0
    assert not soar.assess(row, [], windows, {})["eligible"]


def test_optional_email(workflow, monkeypatch):
    c, admin = workflow
    smtp = MagicMock()
    monkeypatch.setattr(soar.smtplib,"SMTP_SSL",smtp)
    for k,v in {"SOAR_EMAIL":"1","SMTP_FROM":"soc@example.invalid","SMTP_ADMIN":"admin@example.invalid",
                "SMTP_HOST":"mail.example.invalid","SMTP_USER":"","SMTP_PORT":"465"}.items():
        monkeypatch.setenv(k,v)
    evidence(80)
    c.post(REVIEW,headers=admin)
    c.post(REVIEW,headers=admin)
    send = smtp.return_value.__enter__.return_value.send_message
    send.assert_called_once()
    assert "192.0.2.8" not in send.call_args.args[0].get_content()


def test_ingestion_endpoint_and_smtp_outage(workflow, monkeypatch):
    from app.api import detections
    c, admin = workflow
    now = datetime.now(timezone.utc)-timedelta(minutes=2)
    hits = []
    for n in range(5):
        item = alert("lab-"+str(n), now+timedelta(seconds=n), finding=False)
        item["_source"]["data"] = {"win":{"system":{"eventID":"4625"},
                                         "eventdata":{"targetUserName":"lab"}}}
        hits.append(item)

    class Lab(FakeIndexer):
        async def close(self):
            pass

    monkeypatch.setattr(detections,"IndexerClient",lambda:Lab(hits))
    monkeypatch.setenv("SOAR_EMAIL","1")
    monkeypatch.setenv("SMTP_FROM","lab@example.invalid")
    monkeypatch.setenv("SMTP_ADMIN","admin@example.invalid")
    monkeypatch.setenv("SMTP_HOST","smtp.example.invalid")
    monkeypatch.setenv("SMTP_PORT","465")
    mail = MagicMock(side_effect=OSError("SMTP offline"))
    monkeypatch.setattr(soar.smtplib,"SMTP_SSL",mail)
    for _ in range(2):
        response = c.post("/api/detections/run",headers=admin)
        assert response.status_code == 200
        box = c.get(BOX,headers=admin).json()
        assert box["total"] == 1
        assert box["items"][0]["triage"]["events"] == 5
    mail.assert_called_once()
