from datetime import datetime, timedelta, timezone

import pytest

from app.services import advanced_detection as engine
from app.services import cloud_store

from test_security import secured
from test_cloud import cloud, event, post_events
from test_cloud_advanced import advanced

API = "/api/detections/advanced"

START = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

SINGLE = "CS-CLOUD-ACT-016"
REPEATED = "CS-CLOUD-ACT-017"


def login(name, seconds, failure=True, principal="fixture-auth"):
    record = event(
        name,
        "ConsoleLogin",
        (START + timedelta(seconds=seconds)).isoformat(),
    )

    record["eventSource"] = "signin.amazonaws.com"
    record["userIdentity"] = {"principalId": principal}
    record["resources"] = []

    if failure:
        record["errorCode"] = "FailedAuthentication"
    else:
        record.pop("errorCode", None)

    return record


def rule_id(result):
    signature = result["payload"]["signature"]
    return signature[0] if signature else None


def records_by_name():
    return {
        row["payload"]["source_event_id"]: row
        for row in cloud_store.list_records(
            "events", limit=100, offset=0
        )
        if row["scope"].startswith("synthetic:")
    }


@pytest.mark.parametrize("same_time", [False, True])
def test_repeated_cloud_console_failure(advanced, same_time):
    client, headers = advanced

    records = [
        login(f"failure-{i}", 0 if same_time else i)
        for i in range(5)
    ]

    records.append(login("success", 10, failure=False))

    response = post_events(client, headers, *records)
    assert response.status_code == 200, response.text

    items = records_by_name()

    failures = sorted(
        [items[f"failure-{i}"] for i in range(5)],
        key=lambda row: (row["event_at"], row["id"]),
    )

    results = [
        engine.evaluate(row["id"])
        for row in failures
    ]

    assert [rule_id(r) for r in results] == (
        [SINGLE] * 4 + [REPEATED]
    )

    evidence = results[-1]["payload"]["contextual_evidence"]

    assert evidence["threshold"] == 5
    assert evidence["window_seconds"] == 300
    assert len(evidence["event_ids"]) == 5

    result = engine.evaluate(items["success"]["id"])

    assert rule_id(result) is None
    assert result["detected"] == 0

    replay = engine.evaluate(failures[-1]["id"])

    assert rule_id(replay) == REPEATED
    assert replay["risk_score"] == results[-1]["risk_score"]

    assessments = engine.list_assessments(100, 0)
    assert len(assessments) == 6


@pytest.mark.parametrize(
    "boundary",
    [
        "principal",
        "account",
        "region",
        "time",
        "success",
        "provenance",
        "missing_principal",
    ],
)
def test_cloud_auth_context_isolation(advanced, boundary):
    client, headers = advanced

    others = [
        login(f"other-{i}", 596 + i)
        for i in range(4)
    ]

    target = login("target", 600)

    if boundary == "principal":
        for record in others:
            record["userIdentity"] = {
                "principalId": "another-principal"
            }

    elif boundary == "account":
        for record in others:
            record["recipientAccountId"] = "999999999999"

    elif boundary == "region":
        for record in others:
            record["awsRegion"] = "eu-west-1"

    elif boundary == "time":
        for i, record in enumerate(others):
            record["eventTime"] = (
                START + timedelta(seconds=i)
            ).isoformat()

    elif boundary == "success":
        for record in others:
            record.pop("errorCode", None)

    elif boundary == "missing_principal":
        for record in others + [target]:
            record["userIdentity"] = {}

    if boundary == "provenance":
        response = client.post(
            "/api/cloud/imports/cloudtrail",
            headers=headers,
            json={
                "provenance": "authorized_export",
                "records": others,
            },
        )

        assert response.status_code == 200, response.text

        response = post_events(client, headers, target)

    else:
        response = post_events(
            client, headers, *others, target
        )

    assert response.status_code == 200, response.text

    result = engine.evaluate(
        records_by_name()["target"]["id"]
    )

    assert rule_id(result) == SINGLE
    assert result["payload"]["contextual_evidence"] is None


def test_cloud_catalog_seventeen_rules(advanced):
    client, headers = advanced

    response = client.get(
        f"{API}/catalog",
        headers=headers,
    )

    assert response.status_code == 200

    ids = [
        item["id"]
        for item in response.json()["signatures"]
    ]

    ids = [
        rule for rule in ids
        if rule.startswith("CS-CLOUD-ACT-")
    ]

    assert len(ids) == 17

    assert set(ids) == {
        f"CS-CLOUD-ACT-{i:03d}"
        for i in range(1, 18)
    }
