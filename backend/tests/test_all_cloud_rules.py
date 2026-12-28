from datetime import datetime, timezone
import pytest

from test_security import secured
from test_cloud import cloud, event, post_events
from test_cloud_advanced import advanced

API = "/api/detections/advanced"

EXPECTED_MITRE = {'CS-CLOUD-ACT-002': 'T1098.003', 'CS-CLOUD-ACT-003': 'T1098.003', 'CS-CLOUD-ACT-004': 'T1136.003', 'CS-CLOUD-ACT-005': 'T1098.001', 'CS-CLOUD-ACT-006': 'T1098.003', 'CS-CLOUD-ACT-007': 'T1098.003', 'CS-CLOUD-ACT-008': 'T1098.003', 'CS-CLOUD-ACT-009': 'T1087.004', 'CS-CLOUD-ACT-010': 'T1087.004', 'CS-CLOUD-ACT-011': 'T1530', 'CS-CLOUD-ACT-012': 'T1685.002', 'CS-CLOUD-ACT-013': 'T1685.002', 'CS-CLOUD-ACT-014': 'T1578.002', 'CS-CLOUD-ACT-015': 'T1686.001', 'CS-CLOUD-ACT-017': 'T1110'}

DIRECT = [
    ("s3", "PutBucketPolicy", "001"),
    ("iam", "AttachRolePolicy", "002"),
    ("iam", "PutRolePolicy", "003"),
    ("iam", "CreateUser", "004"),
    ("iam", "CreateAccessKey", "005"),
    ("iam", "AttachUserPolicy", "006"),
    ("iam", "PutUserPolicy", "007"),
    ("iam", "AddUserToGroup", "008"),
    ("cloudtrail", "StopLogging", "012"),
    ("cloudtrail", "DeleteTrail", "013"),
]

CONTEXT = [
    ("iam", "ListUsers", "009", 5),
    ("iam", "ListRoles", "010", 5),
    ("s3", "GetObject", "011", 10),
    ("ec2", "RunInstances", "014", 3),
]


def make_event(service, action, index):
    record = event(
        event_id=f"lab-{action}-{index}",
        event_type=action,
    )
    record["eventTime"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    record["eventSource"] = f"{service}.amazonaws.com"
    record["resources"] = []
    return record


def evaluate(advanced, records, target, expected):
    client, headers = advanced

    response = post_events(client, headers, *records)
    assert response.status_code == 200, response.text

    response = client.get(
        "/api/cloud/events",
        headers=headers,
    )
    assert response.status_code == 200

    item = next(
        row for row in response.json()["items"]
        if row["payload"]["source_event_id"] == target
    )

    response = client.post(
        f"{API}/evaluate",
        headers=headers,
        json={"event_id": item["id"]},
    )

    assert response.status_code == 200, response.text

    result = response.json()
    signature = result["payload"]["signature"]
    actual = signature[0] if signature else None

    assert actual == expected
    assert bool(result["detected"]) == bool(expected)

    response = client.get(
        f"{API}/assessments",
        headers=headers,
    )
    assert response.status_code == 200

    saved = next(
        row for row in response.json()["items"]
        if row["event_id"] == item["id"]
    )

    assert saved["risk_score"] == result["risk_score"]
    technique = EXPECTED_MITRE.get(expected)
    reference = result["payload"]["mitre"]
    assert (reference["technique_id"] if reference else None) == technique
    assert result["mitre_reference"] == reference
    assert saved["mitre_reference"] == reference
    assert saved["payload"]["mitre"] == reference

    return result


@pytest.mark.parametrize("service,action,rule", DIRECT)
@pytest.mark.parametrize("success", [True, False])
def test_direct(advanced, service, action, rule, success):
    record = make_event(service, action, 0)

    if not success:
        record["errorCode"] = "AccessDenied"

    expected = f"CS-CLOUD-ACT-{rule}" if success else None

    evaluate(
        advanced, [record], record["eventID"], expected
    )


@pytest.mark.parametrize("service,action,rule,threshold", CONTEXT)
@pytest.mark.parametrize("trigger", [True, False])
def test_context(
    advanced, service, action, rule, threshold, trigger
):
    count = threshold if trigger else threshold - 1

    records = [
        make_event(service, action, i)
        for i in range(count)
    ]

    expected = f"CS-CLOUD-ACT-{rule}" if trigger else None

    evaluate(
        advanced, records,
        records[-1]["eventID"], expected
    )


@pytest.mark.parametrize(
    "port,cidr,expected",
    [
        (22, "0.0.0.0/0", "CS-CLOUD-ACT-015"),
        (3389, "0.0.0.0/0", "CS-CLOUD-ACT-015"),
        (22, "192.0.2.0/24", None),
        (443, "0.0.0.0/0", None),
    ],
)
def test_network(advanced, port, cidr, expected):
    record = make_event(
        "ec2", "AuthorizeSecurityGroupIngress", 0
    )

    record["requestParameters"] = {
        "ipPermissions": {
            "items": [{
                "ipProtocol": "tcp",
                "fromPort": port,
                "toPort": port,
                "ipRanges": {
                    "items": [{"cidrIp": cidr}]
                },
            }]
        }
    }

    evaluate(
        advanced, [record], record["eventID"], expected
    )


def test_catalog(advanced):
    client, headers = advanced

    response = client.get(
        f"{API}/catalog",
        headers=headers,
    )

    assert response.status_code == 200

    import json
    catalog = json.dumps(response.json())

    for i in range(1, 16):
        assert f"CS-CLOUD-ACT-{i:03d}" in catalog


def test_mitre_advanced_catalog(advanced):
    client, headers = advanced
    response = client.get(f"{API}/catalog", headers=headers)
    assert response.status_code == 200
    data = response.json()
    rows = {r["id"]: r for r in data["signatures"]}
    expected_ids = {f"CS-CLOUD-ACT-{i:03d}" for i in range(1, 18)}
    expected_ids |= {"CS-K8S-001", "CS-K8S-002"}
    assert len(data["signatures"]) == 19
    assert set(rows) == expected_ids
    mapped = {key: value["mitre"]["technique_id"]
              for key, value in rows.items() if value["mitre"] is not None}
    assert mapped == EXPECTED_MITRE
    assert len(mapped) == 15
    assert len(set(mapped.values())) == 9
    assert data["mitre_mapping_version"]


def test_mitre_historical_projection():
    from app.services.advanced_mitre import with_mitre_reference
    existing = {"payload": {"signature": ["CS-CLOUD-ACT-005", "IAM"]}}
    original = {"payload": {"signature": ["CS-CLOUD-ACT-005", "IAM"]}}
    result = with_mitre_reference(existing)
    assert existing == original
    assert result["payload"] == original["payload"]
    assert result["mitre_reference"]["technique_id"] == "T1098.001"
    for rule in ("CS-CLOUD-ACT-001", "CS-CLOUD-ACT-016", "CS-K8S-001", "CS-K8S-002"):
        assert with_mitre_reference({"payload": {"signature": [rule, "test"]}})["mitre_reference"] is None
    assert with_mitre_reference({"payload": {"signature": None}})["mitre_reference"] is None
    assert with_mitre_reference({"payload": {}})["mitre_reference"] is None
    result = with_mitre_reference({"payload": {"signature": ["CS-CLOUD-ACT-017", "test"]}})
    assert result["mitre_reference"]["technique_id"] == "T1110"
