from datetime import datetime, timezone, timedelta
from uuid import UUID

from app.services import advanced_detection as engine
from app.services import cloud_store

from test_security import secured
from test_cloud import cloud, event, post_events
from test_cloud_advanced import advanced

API = "/api/cloud/imports/kubernetes"

SOURCE = "kubernetes-audit-import"

START = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def record(i, code=403, principal="fixture-observer", seconds=None):
    return {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "level": "Metadata",
        "stage": "ResponseComplete",
        "auditID": str(UUID(int=i + 1)),
        "stageTimestamp": (
            START + timedelta(
                seconds=i if seconds is None else seconds
            )
        ).isoformat(),
        "verb": "list",
        "user": {"username": "fixture-admin"},
        "impersonatedUser": {"username": principal},
        "objectRef": {
            "namespace": "cloudsentinel-lab",
            "resource": "configmaps",
        },
        "responseStatus": {"code": code},
    }


def import_records(client, headers, records):
    return client.post(
        API,
        headers=headers,
        json={
            "cluster": "cloudsentinel-k8s",
            "records": records,
        },
    )


def get_events():
    return cloud_store.list_records(
        "events",
        limit=100,
        offset=0,
        source=SOURCE,
    )


def rule_id(result):
    signature = result["payload"]["signature"]
    return signature[0] if signature else None


def test_kubernetes_import_replay_and_detection(advanced):
    client, headers = advanced

    records = [record(i) for i in range(5)]
    records.append(record(5, code=200))

    first = import_records(client, headers, records)

    assert first.status_code == 200, first.text
    assert first.json()["runs"][0]["events_added"] == 6

    replay = import_records(client, headers, records)

    assert replay.status_code == 200
    assert replay.json()["runs"][0]["events_added"] == 0

    items = sorted(
        get_events(),
        key=lambda item: (item["event_at"], item["id"]),
    )

    assert len(items) == 6

    results = [engine.evaluate(item["id"]) for item in items]

    assert [rule_id(r) for r in results] == [
        "CS-K8S-001",
        "CS-K8S-001",
        "CS-K8S-001",
        "CS-K8S-001",
        "CS-K8S-002",
        None,
    ]

    evidence = results[4]["payload"]["contextual_evidence"]

    assert evidence["threshold"] == 5
    assert evidence["window_seconds"] == 300
    assert len(evidence["event_ids"]) == 5

    assert results[5]["detected"] == 0

    engine.evaluate(items[4]["id"])

    assert len(engine.list_assessments(100, 0)) == 6


def test_kubernetes_identity_and_window_isolation(advanced):
    client, headers = advanced

    records = [
        record(i, seconds=i)
        for i in range(5)
    ]

    records.extend([
        record(5, seconds=600),
        record(6, principal="other-account", seconds=601),
    ])

    response = import_records(client, headers, records)

    assert response.status_code == 200

    items = sorted(
        get_events(),
        key=lambda item: item["event_at"],
    )

    assert rule_id(
        engine.evaluate(items[5]["id"])
    ) == "CS-K8S-001"

    assert rule_id(
        engine.evaluate(items[6]["id"])
    ) == "CS-K8S-001"


def test_kubernetes_import_validation(advanced):
    client, headers = advanced

    bad = record(0)
    bad["stage"] = "RequestReceived"

    response = import_records(client, headers, [bad])

    assert response.status_code == 422

    bad = record(1)
    bad["objectRef"]["namespace"] = "another-namespace"

    response = import_records(client, headers, [bad])

    assert response.status_code == 422
    assert get_events() == []


def test_kubernetes_source_isolation(advanced):
    client, headers = advanced

    fake = event(
        event_id="synthetic-kubernetes",
        event_type="AccessForbidden",
    )

    fake["eventSource"] = "kubernetes.amazonaws.com"
    fake["errorCode"] = "AccessDenied"

    response = post_events(client, headers, fake)

    assert response.status_code == 200

    items = cloud_store.list_records(
        "events", limit=100, offset=0
    )

    target = next(
        row for row in items
        if row["payload"]["source_event_id"]
        == "synthetic-kubernetes"
    )

    assert rule_id(engine.evaluate(target["id"])) is None


def test_kubernetes_catalog(advanced):
    client, headers = advanced

    response = client.get(
        "/api/detections/advanced/catalog",
        headers=headers,
    )

    assert response.status_code == 200

    ids = [
        item["id"]
        for item in response.json()["signatures"]
    ]

    assert len(ids) == 19

    assert set(ids) == {
        *[
            f"CS-CLOUD-ACT-{i:03d}"
            for i in range(1, 18)
        ],
        "CS-K8S-001",
        "CS-K8S-002",
    }


def test_kubernetes_requires_authentication(advanced):
    client, _ = advanced

    response = client.post(
        API,
        json={
            "cluster": "cloudsentinel-k8s",
            "records": [record(0)],
        },
    )

    assert response.status_code == 401
