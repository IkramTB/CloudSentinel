from datetime import datetime, timedelta, timezone

import pytest

from app.services import advanced_detection as engine, cloud_store, database
from app.services.advanced_schema import migrate_advanced_schema
from app.services.collectors.base import utc
from test_cloud import ACCOUNT, ASSET, REGION, SCOPE, TIME, cloud, event, post_events
from test_security import add_user, secured, sign_in


PRINCIPAL = "fixture-principal"
API = "/api/detections/advanced"


@pytest.fixture
def advanced(cloud):
    migrate_advanced_schema(database.DATABASE_PATH)
    migrate_advanced_schema(database.DATABASE_PATH)
    return cloud


def test_v5_requires_v4(secured):
    with pytest.raises(ValueError, match="v4"):
        migrate_advanced_schema(database.DATABASE_PATH)
    with database.get_connection() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3


def test_calibration_anomaly_and_idempotence(advanced):
    client, headers = advanced
    start = datetime(2026, 1, 1, 9, tzinfo=timezone.utc)
    starts = [start + timedelta(minutes=5 * i) for i in range(8)]
    reference = [event(f"baseline-{i}", "GetBucketLocation", utc(t)) for i, t in enumerate(starts)]
    window = utc(start + timedelta(hours=1))
    unusual = [event(f"eval-{i}", "GetBucketLocation", window) for i in range(6)]
    assert post_events(client, headers, *reference, *unusual).status_code == 200
    spec = {"scope": SCOPE, "principal": PRINCIPAL, "starts": [utc(t) for t in starts], "reviewed_benign": True}
    first = client.post(f"{API}/baselines", json=spec, headers=headers)
    assert first.status_code == 200
    assert first.json()["sample_count"] == 8
    assert client.post(f"{API}/baselines", json=spec, headers=headers).json()["id"] == first.json()["id"]
    items = cloud_store.list_records("events", limit=50, offset=0)
    reference_id = next(row["id"] for row in items if row["payload"]["source_event_id"] == "baseline-0")
    assert engine.evaluate(reference_id)["payload"]["anomaly"]["status"] == "insufficient_disjoint_baseline"
    eval_id = next(row["id"] for row in items if row["payload"]["source_event_id"] == "eval-0")
    result = client.post(f"{API}/evaluate", json={"event_id": eval_id}, headers=headers)
    assert result.status_code == 200
    record = result.json()
    assert record["risk_score"] == 60
    assert record["payload"]["anomaly"]["is_anomaly"]
    assert len(record["payload"]["anomaly"]["event_ids"]) == 6
    assert record["payload"]["signature"] is None
    assert engine.evaluate(eval_id)["risk_score"] == 60
    assert len(client.get(f"{API}/assessments", headers=headers).json()["items"]) == 2
    spec["starts"][-1] = window
    action = event("contamination", "PutBucketPolicy", window)
    assert post_events(client, headers, action).status_code == 200
    assert client.post(f"{API}/baselines", json=spec, headers=headers).status_code == 422


def test_explicit_wazuh_binding_and_context(advanced):
    client, headers = advanced
    body = dict(provenance="authorized_export", records=[event()])
    assert client.post("/api/cloud/imports/cloudtrail", json=body, headers=headers).status_code == 200
    assert post_events(client, headers, event()).status_code == 200
    asset = dict(resource_id=ASSET, kind="bucket", name="fixture",
                 tags={"criticality": "critical"}, public_policy=True)
    snapshot = dict(provenance="authorized_export", account_id=ACCOUNT, region=REGION, service="s3",
                    observed_at="2026-01-01T11:00:00Z", resources=[asset])
    assert client.post("/api/cloud/imports/inventory", json=snapshot, headers=headers).status_code == 200
    detection = dict(fingerprint="fixture-auth", rule_id="CS-AUTH-001", rule_name="Fixture",
                     agent_id="fixture-agent", username=PRINCIPAL, severity="high", risk_score=65,
                     first_seen="2026-01-01T11:57:00Z", last_seen="2026-01-01T11:59:00Z")
    database.save_detection(detection, source_event_ids=["fixture-wazuh"])
    records = cloud_store.list_records("events", limit=10, offset=0)
    real = next(row for row in records if row["scope"].startswith("authorized_export:"))
    synthetic = next(row for row in records if row["scope"] == SCOPE)
    first = engine.evaluate(real["id"])
    assert first["payload"]["correlation"] is None
    assert first["risk_score"] == 74.5
    binding = dict(scope=real["scope"], principal=PRINCIPAL, agent="fixture-agent",
                   username=PRINCIPAL, operator_verified=True)
    assert client.post(f"{API}/bindings", json=binding, headers=headers).status_code == 200
    result = engine.evaluate(real["id"])
    assert result["risk_score"] == 84.5
    assert result["payload"]["correlation"]["source_event_ids"] == ["fixture-wazuh"]
    assert result["payload"]["context"]["criticality_basis"] == "declared"
    assert result["payload"]["factors"]["context"] == 8
    engine.bind_identity(SCOPE, PRINCIPAL, "fixture-agent", PRINCIPAL, 1)
    assert engine.evaluate(synthetic["id"])["payload"]["correlation"] is None


def test_calibration_permissions_and_explicit_cold_start(advanced):
    client, headers = advanced
    add_user(client, "analyst", "analyst-test", headers)
    add_user(client, "observer", "observer-test", headers)
    analyst = sign_in(client, "analyst-test")
    observer = sign_in(client, "observer-test")
    binding = dict(scope=SCOPE, principal=PRINCIPAL, agent="fixture", username="fixture", operator_verified=True)
    assert client.post(f"{API}/bindings", headers=analyst, json=binding).status_code == 403
    assert client.get(f"{API}/assessments", headers=observer).status_code == 403
    assert client.get(f"{API}/catalog").status_code == 401
    assert post_events(client, headers, event(event_type="GetBucketLocation")).status_code == 200
    event_id = cloud_store.list_records("events", limit=1, offset=0)[0]["id"]
    response = client.post(f"{API}/evaluate", headers=analyst, json={"event_id": event_id})
    assert response.status_code == 200
    assert response.json()["risk_score"] is None
    assert response.json()["payload"]["anomaly"]["status"] == "insufficient_disjoint_baseline"


def test_risk_is_bounded_and_explained():
    context = {"criticality": "critical", "criticality_basis": "declared",
               "posture_findings": [{"severity": "critical"}]}
    score, factors = engine.risk(True, {"is_anomaly": True, "anomaly_score": 1}, True, context)
    assert score == 99.5
    assert factors["context"] == 8
