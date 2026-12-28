import json
import pytest

from test_security import secured, add_user, sign_in
from test_cloud import cloud
from test_cloud_advanced import advanced
from test_incidents import workflow

from app.services import (
    database, incidents, cspm, s3_remediation as s
)
from datetime import datetime, timezone
from app.services.collectors.inventory import InventoryImport, collect_inventory
from app.api.incidents import Transition
from fastapi import HTTPException


@pytest.mark.parametrize("failure", [False, True])
def test_remediation(workflow, monkeypatch, failure):
    client, admin = workflow
    monkeypatch.setenv("CLOUDSENTINEL_SOAR_MOTO", "1")

    add_user(client, "admin", "remediation-reviewer", admin)
    reviewer = sign_in(client, "remediation-reviewer")

    body = InventoryImport(
        provenance="synthetic", account_id=s.ACCOUNT, region=s.REGION,
        service="s3", observed_at=datetime.now(timezone.utc),
        resources=[dict(resource_id=s.RESOURCE, name=s.BUCKET, kind="bucket",
                        public_policy=True, public_block=[False]*4)])
    batch = collect_inventory(body, source="moto", lab=True)
    before = dict(policy=s.PUBLIC_POLICY, public=True, public_block=dict.fromkeys(s.PROTECTION, False))
    monkeypatch.setattr(s, "inspect", lambda **kwargs: before)
    monkeypatch.setattr(s, "local_client", lambda *a, **kw: pytest.fail("SDK interdit"))
    user = client.get("/api/auth/me", headers=admin).json()

    with incidents.connection(True) as db:
        report = cspm.persist(
            db, user, "test-remediation",
            [batch], batch.errors, "manual"
        )

    ident = next(
        item["incident"] for item in report["critical"]
        if item["resource"] == s.RESOURCE
        and item["control"] == "CS-CSPM-S3-01"
    )

    assert ident
    url = "/api/incidents/" + ident

    assert client.post(url + "/transition", headers=admin, json={
        "version": 1, "status": "TRIAGED", "reason": "Test SOC"
    }).status_code == 200

    response = client.post(url + "/playbooks", headers=admin, json={
        "version": 2,
        "playbook": "s3-lab-remediation",
        "reason": "Validation laboratoire"
    })

    assert response.status_code == 200, response.text

    route = "/api/response/approvals/" + response.json()["id"]

    assert client.post(route + "/execute").status_code == 401
    assert client.post(route + "/execute", headers=admin).status_code == 409

    assert client.post(route + "/approve", headers=admin, json={
        "reason": "Auto approbation"
    }).status_code == 403

    assert client.post(route + "/approve", headers=reviewer, json={
        "reason": "Verification independante"
    }).status_code == 200

    calls = []

    def execute(**kwargs):
        calls.append(kwargs)

        with database.get_connection() as db:
            record = db.execute(
                "SELECT result FROM playbook_runs"
            ).fetchone()
            assert json.loads(record[0])["status"] == "RUNNING"

        with pytest.raises(HTTPException) as exc:
            incidents.change(
                ident, user, "test", "transition",
                Transition(version=2, status="IN_PROGRESS",
                           reason="Modification concurrente")
            )

        assert exc.value.status_code == 409

        if failure:
            raise RuntimeError("Panne simulee")

        return {
            "mode": "moto", "before": before, "after": {"verified": True},
            "external_actions": 2,
            "verified": True
        }

    monkeypatch.setattr(s, "execute", execute)

    result = client.post(route + "/execute", headers=admin)

    assert result.status_code == 200, result.text

    expected = "UNCERTAIN" if failure else "SUCCEEDED"

    assert result.json()["status"] == expected
    assert result.json()["verified"] is not failure
    assert len(calls) == 1

    assert client.post(
        route + "/execute", headers=admin
    ).status_code == 409

    assert len(calls) == 1
