from app.services import analytics_schema, database
from app.services.collectors import localstack
import httpx
import pytest
from test_incidents import workflow
from test_cloud_advanced import advanced
from test_cloud import cloud
from test_security import add_user, secured, sign_in


def test_mitre_temporal_has_empty_intervals_and_filters(advanced):
    api, auth = advanced
    for idx, ts in enumerate(("2026-01-01T01:00:00Z","2026-01-01T03:00:00Z")):
        database.save_detection({"fingerprint":f"fixture-{idx}","rule_id":"fixture","rule_name":"Test",
            "severity":"medium","risk_score":45,"first_seen":ts,"last_seen":ts,
            "mitre":{"technique_id":"T1112","technique_name":"T1234"}}, source_event_ids=[f"src-{idx}"])
    response = api.get("/api/dashboard/mitre/timeline",headers=auth,params={
        "start":"2026-01-01T01:00:00+01:00","end":"2026-01-01T04:00:00+01:00","bucket":"hour"})
    assert response.status_code == 200
    result=response.json()
    assert result["techniques"]==["T1112"]
    assert [b["counts"]["T1112"] for b in result["buckets"]]==[0,1,0]


def test_posture_group_permissions(advanced):
    api,auth=advanced
    add_user(api,"observer","posture-observer",auth)
    observer=sign_in(api,"posture-observer")
    assert api.get("/api/dashboard/posture/groups",headers=observer).status_code==403
    assert api.get("/api/dashboard/posture/groups",headers=auth).json()["items"]==[]
    assert api.get("/api/dashboard/posture/groups?group=unsupported",headers=auth).status_code==422


def test_incident_metrics_exclude_false_positives_from_mttr(workflow):
    api, auth = workflow
    ids=[]
    for idx in range(2):
        created=api.post("/api/incidents",headers=auth,json={"title":"Fixture","category":"lab",
                 "severity":"low","description":"Mesure locale"})
        ids.append(created.json()["id"])
    with database.get_connection() as db:
        db.execute("UPDATE incidents SET created_at='2026-01-01T10:00:00Z',resolved_at='2026-01-01T10:30:00Z',status='FALSE_POSITIVE' WHERE id=?",(ids[0],))
        db.execute("UPDATE incidents SET created_at='2026-01-01T10:00:00Z',resolved_at='2026-01-01T11:00:00Z',status='RESOLVED' WHERE id=?",(ids[1],))
        db.execute("UPDATE incident_timeline SET at='2026-01-01T10:00:00Z' WHERE incident_id=?",(ids[1],))
        db.execute("""INSERT INTO incident_timeline(incident_id,actor_id,at,kind,payload,request_id)
            VALUES (?,1,'2026-01-01T10:05:00Z','transition','{"next":"IN_PROGRESS"}','test')""",(ids[1],))
    response=api.get("/api/dashboard/incidents/metrics",headers=auth,params={
        "start":"2026-01-01T10:00:00Z","end":"2026-01-01T12:00:00Z","bucket":"hour"})
    assert response.status_code==200
    report=response.json()
    assert report["durations"]=={"mtta_eligible":1,"mtta_seconds":300.0,"mttr_eligible":1,"mttr_seconds":3600.0}
    assert [row["counts"]["created_at"] for row in report["buckets"]]==[2,0]
    assert [row["counts"]["resolved_at"] for row in report["buckets"]]==[0,1]
    assert report["workflow"]=={"requests":0,"simulations":0}


def test_index_migration_preserves_existing_routes(workflow):
    api, auth = workflow
    analytics_schema.migrate_analytics_schema(database.DATABASE_PATH)
    analytics_schema.migrate_analytics_schema(database.DATABASE_PATH)
    with database.get_connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
        plan = db.execute("""EXPLAIN QUERY PLAN SELECT id,last_seen FROM detections
            WHERE rule_id=? ORDER BY last_seen DESC,id DESC LIMIT 50""", ("fixture",)).fetchall()
        assert any("idx_detections_rule_seen" in row[3] for row in plan)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    for route in ("/api/incidents", "/api/dashboard/overview", "/api/cloud/assets",
                  "/api/detections/advanced/assessments", "/api/ingestion/status"):
        assert api.get(route, headers=auth).status_code == 200


def test_simulator_identity_requires_expected_loopback_service(monkeypatch):
    requests = []

    def simulate(request):
        requests.append(str(request.url))
        if request.url.path == "/moto-api/":
            return httpx.Response(200, text="<title>Moto</title>", headers={"content-type":"text/html"})
        return httpx.Response(200, json={"other":"service"})

    client_class = httpx.Client
    monkeypatch.setattr(localstack.httpx, "Client", lambda **kwargs: client_class(
        transport=httpx.MockTransport(simulate), **kwargs))
    localstack.verify_simulator("moto")
    with pytest.raises(localstack.CollectorUnavailable):
        localstack.verify_simulator("localstack")
    assert requests == ["http://127.0.0.1:4566/moto-api/", "http://127.0.0.1:4566/_localstack/health"]
