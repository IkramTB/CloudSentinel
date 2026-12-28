from test_security import secured
from test_cloud import cloud
from test_cloud_advanced import advanced

from app.services.mitre_coverage import catalog_coverage


def test_mitre_catalog_coverage():
    result = catalog_coverage()
    assert result["total_rules"] == 24
    assert result["mapped_rules"] == 19
    assert result["unmapped_rules"] == 5
    assert result["coverage_rate"] == 19 / 24
    assert set(result["techniques"]) == {
        "T1110", "T1112", "T1098.001", "T1098.003", "T1136.003",
        "T1087.004", "T1530", "T1685.002", "T1578.002", "T1686.001",
    }
    assert {s["source"]: (s["total_rules"], s["mapped_rules"])
            for s in result["sources"]} == {
        "wazuh": (5, 4), "aws": (17, 15), "kubernetes": (2, 0),
    }
    assert {r["rule_id"] for s in result["sources"] for r in s["rules"]
            if r["technique"] is None} == {
        "CS-DB-001", "CS-CLOUD-ACT-001", "CS-CLOUD-ACT-016",
        "CS-K8S-001", "CS-K8S-002",
    }


def test_mitre_coverage_api(advanced):
    client, headers = advanced
    endpoint = "/api/dashboard/mitre/coverage"
    response = client.get(endpoint, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json() == catalog_coverage()
    denied = client.get(endpoint, headers={"Authorization": "Bearer invalid-coverage-token"})
    assert denied.status_code in (401, 403)
    historical = client.get("/api/dashboard/mitre", headers=headers)
    assert historical.status_code == 200, historical.text
    assert historical.json()["source"] == "wazuh"
