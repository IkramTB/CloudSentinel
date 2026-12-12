from app.services import database
from test_cloud_advanced import advanced
from test_cloud import cloud
from test_security import secured, add_user, sign_in


def test_overview_and_timeline(advanced):
    client, headers = advanced
    database.save_detection(dict(fingerprint="soc", rule_id="SOC", rule_name="Fixture",
        severity="high", risk_score=71, first_seen="2026-01-01T00:00:00+00:00",
        last_seen="2026-01-01T01:00:00+00:00"), source_event_ids=["soc-event"])
    response = client.get("/api/dashboard/timeline", headers=headers, params={
        "start": "2026-01-01T01:00:00+01:00", "end": "2026-01-01T03:00:00+01:00"})
    assert response.status_code == 200
    assert [slot["count"] for slot in response.json()["buckets"]] == [0, 1]
    assert client.get("/api/dashboard/overview", headers=headers).json()["total"] == 1
    risk = client.get("/api/dashboard/risk", headers=headers).json()["versions"]
    assert risk["historical_unversioned"]["high"] == 1 and risk["2.0-cloud"]["mean"] is None
    result = client.get("/api/detections/1", headers=headers).json()
    assert result["score_version"] is None and result["evidence"][0]["source_event_id"] == "soc-event"


def test_filters_export_and_permissions(advanced):
    client, headers = advanced
    add_user(client, "observer", "observer-soc", headers)
    observer = sign_in(client, "observer-soc")
    assert client.get("/api/dashboard/overview", headers=observer).json()["cloud"] is None
    for route in ("/api/dashboard/assets", "/api/dashboard/sources", "/api/dashboard/posture",
                  "/api/reports/detections", "/api/detections/search"):
        assert client.get(route, headers=observer).status_code == 403
    database.save_detection(dict(fingerprint="export", rule_id="SOC", rule_name="  =1+1",
        severity="high", risk_score=80, first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-01T00:00:00Z"),
        source_event_ids=["export-event"])
    assert client.get("/api/reports/detections?format=csv", headers=headers).text.find("'  =1+1") >= 0
    assert client.get("/api/reports/detections", headers=headers).json()["version"] == 1
    assert client.get("/api/detections/search?min_risk=90", headers=headers).json()["items"] == []
    assert client.get("/api/detections/search?limit=101", headers=headers).status_code == 422
    assert client.get("/api/dashboard/posture", headers=headers).json()["compliance_rate"] is None
