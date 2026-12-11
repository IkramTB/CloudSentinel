from types import SimpleNamespace

import pytest

from app.services import cloud_store, database
from app.services.cloud_schema import migrate_cloud_schema
from app.services.collectors.localstack import CollectorUnavailable, require_loopback
from test_security import add_user, secured, sign_in


TIME = "2026-01-01T12:00:00Z"
ACCOUNT = "000000000000"
REGION = "us-east-1"
ASSET = "arn:aws:s3:::fixture"
SCOPE = f"synthetic:{ACCOUNT}:{REGION}"


@pytest.fixture
def cloud(secured):
    migrate_cloud_schema(database.DATABASE_PATH)
    migrate_cloud_schema(database.DATABASE_PATH)
    return secured, sign_in(secured)


def event(event_id="sample", event_type="PutBucketPolicy", event_at=TIME):
    return dict(eventID=event_id, eventTime=event_at, eventSource="s3.amazonaws.com",
                eventName=event_type, recipientAccountId=ACCOUNT, awsRegion=REGION,
                userIdentity={"principalId": "fixture-principal"}, resources=[{"ARN": ASSET}])


def post_events(client, headers, *events):
    return client.post("/api/cloud/imports/cloudtrail", headers=headers,
                       json={"provenance": "synthetic", "records": events})


def test_cloudtrail_replay_and_atomic_conflict(cloud):
    client, headers = cloud
    first = post_events(client, headers, event())
    assert first.status_code == 200, first.text
    assert first.json()["runs"][0]["events_added"] == 1
    assert post_events(client, headers, event(event_at="2026-01-01T13:00:00+01:00")).json()["runs"][0]["events_added"] == 0
    assert post_events(client, headers, event("new"), event(event_type="DeleteBucket")).status_code == 409
    records = client.get("/api/cloud/events?limit=1", headers=headers).json()["items"]
    assert len(records) == 1 and records[0]["payload"]["source_event_id"] == "sample"
    assert records[0]["event_at"] == "2026-01-01T12:00:00.000000+00:00"
    assert len(client.get("/api/cloud/collectors/status", headers=headers).json()["runs"]) == 2


def test_inventory_history_and_posture(cloud):
    client, headers = cloud
    bucket = dict(resource_id=ASSET, name="fixture", kind="bucket", public_policy=True)
    body = dict(account_id=ACCOUNT, region=REGION, service="s3",
                provenance="synthetic", observed_at=TIME, resources=[bucket])
    url = "/api/cloud/imports/inventory"
    assert client.post(url, headers=headers, json=body).status_code == 200
    assert client.get("/api/cloud/posture/summary", headers=headers).json()["counts"] == {"FAIL": 1, "UNKNOWN": 1}
    bucket["public_policy"] = False
    body["observed_at"] = "2026-01-01T12:01:00Z"
    assert client.post(url, headers=headers, json=body).status_code == 200
    item = client.get("/api/cloud/assets", headers=headers).json()["items"][0]
    history = client.get(f"/api/cloud/assets/{item['id']}", headers=headers).json()["history"]
    assert [obs["payload"]["metadata"]["public_policy"] for obs in history] == [False, True]
    assert cloud_store.posture(SCOPE) == {"PASS": 1, "UNKNOWN": 1}


def test_cloud_rbac_and_v3_degradation(secured):
    admin = sign_in(secured)
    assert secured.get("/api/cloud/assets", headers=admin).status_code == 503
    migrate_cloud_schema(database.DATABASE_PATH)
    add_user(secured, "observer", "observer-test", admin)
    assert secured.get("/api/cloud/sources").status_code == 401
    assert secured.get("/api/cloud/events", headers=sign_in(secured, "observer-test")).status_code == 403
    assert secured.get("/api/cloud/assets", headers=admin).status_code == 200


def test_prowler_replay_and_archive(cloud):
    client, headers = cloud
    record = dict(Id="mock-1", ProductArn="arn:aws:securityhub:us-east-1::product/prowler/prowler",
                  GeneratorId="fixture-control", AwsAccountId=ACCOUNT, Region=REGION,
                  UpdatedAt=TIME, Compliance={"Status": "FAILED"}, Severity={"Label": "HIGH"},
                  Resources=[{"Id": ASSET, "Type": "AwsS3Bucket"}], Title="Fixture")
    url = "/api/cloud/imports/prowler"
    body = {"provenance": "synthetic", "findings": [record]}
    assert client.post(url, headers=headers, json=body).json()["runs"][0]["findings_added"] == 1
    assert client.post(url, headers=headers, json=body).json()["runs"][0]["findings_added"] == 0
    record.update(RecordState="ARCHIVED", UpdatedAt="2026-01-01T12:01:00Z")
    assert client.post(url, headers=headers, json=body).status_code == 200
    assert cloud_store.posture(SCOPE) == {}


@pytest.mark.parametrize("url", [
    "https://s3.amazonaws.com", "http://127.0.0.1:4567", "http://test@127.0.0.1:4566",
])
def test_localstack_destination_escapes_are_rejected(url):
    require_loopback(SimpleNamespace(url="http://127.0.0.1:4566/test"))
    with pytest.raises(CollectorUnavailable):
        require_loopback(SimpleNamespace(url=url))
