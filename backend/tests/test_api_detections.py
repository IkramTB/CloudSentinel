
import httpx
from fastapi.testclient import TestClient

import app.main as main_module
import app.api.detections as detections_module


def make_fake_components(monkeypatch, save_results=None):
    """Remplace les dépendances externes par des composants simulés."""

    class FakeIndexerClient:
        instances = []

        def __init__(self):
            self.closed = False
            self.__class__.instances.append(self)

        async def get_alerts(self, size=100):
            return {
                "hits": {
                    "total": {"value": 1},
                    "hits": [{"_id": "event-001"}],
                }
            }

        async def close(self):
            self.closed = True

    class FakeRuleEngine:
        def evaluate_event(self, event):
            return [{
                "rule_id": "TEST-001",
                "rule_name": "Test detection",
                "category": "file_integrity",
                "severity": "medium",
                "status": "candidate",
                "message": "Synthetic test event",
                "mitre": [],
                "risk_score": 50,
            }]

    class FakeCorrelationEngine:
        def correlate_events(self, events):
            return []

    class FakeRiskScorer:
        FORMULA_VERSION = "test"

        def score(self, detection, anomaly_score=0.0,
                  asset_criticality="unknown"):
            return {
                "risk_score": 45,
                "risk_level": "medium",
            }

    monkeypatch.setattr(
        main_module, "initialize_database", lambda: None
    )
    monkeypatch.setattr(
        detections_module, "IndexerClient", FakeIndexerClient
    )
    monkeypatch.setattr(
        detections_module, "RuleEngine", FakeRuleEngine
    )
    monkeypatch.setattr(
        detections_module, "CorrelationEngine", FakeCorrelationEngine
    )
    monkeypatch.setattr(
        detections_module, "RiskScorer", FakeRiskScorer
    )
    monkeypatch.setattr(
        detections_module,
        "normalize_alert",
        lambda alert: {
            "timestamp": "2026-12-07T10:00:00+00:00",
            "agent": {
                "id": "001",
                "name": "CloudSentinel-Test",
            },
            "event": {
                "family": "file_fim",
                "type": "test",
            },
        },
    )

    results = save_results or [
        {
            "saved": True,
            "action": "created",
            "detection_id": 1,
            "new_events": 1,
        }
    ]
    def fake_save_detection(
        detection,
        source_event_ids=None,
        source_events=None
    ):
        if not results:
            return {
                "saved": False,
                "reason": "duplicate_events",
                "detection_id": 1,
            }
        return results.pop(0)

    monkeypatch.setattr(
        detections_module,
        "save_detection",
        fake_save_detection,
    )

    return FakeIndexerClient

def test_get_detections(monkeypatch):
    monkeypatch.setattr(
        main_module, "initialize_database", lambda: None
    )

    expected = {
        "total": 1,
        "returned": 1,
        "limit": 50,
        "offset": 0,
        "items": [{"id": 1, "rule_id": "TEST-001"}],
    }

    monkeypatch.setattr(
        detections_module,
        "list_detections",
        lambda **kwargs: expected,
    )

    with TestClient(main_module.app) as client:
        response = client.get("/api/detections/")

    assert response.status_code == 200
    assert response.json() == expected


def test_run_detection_with_fake_indexer(monkeypatch):
    fake_client = make_fake_components(monkeypatch)

    with TestClient(main_module.app) as client:
        response = client.post("/api/detections/run?size=10")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "success"
    assert data["alerts_analyzed"] == 1
    assert data["detections_generated"] == 1
    assert data["detections_persisted"] == 1

    assert len(fake_client.instances) == 1
    assert fake_client.instances[0].closed is True


def test_run_detection_idempotency_response(monkeypatch):
    results = [
        {
            "saved": True,
            "action": "created",
            "detection_id": 1,
            "new_events": 1,
        },
        {
            "saved": False,
            "reason": "duplicate_events",
            "detection_id": 1,
        },
    ]

    make_fake_components(monkeypatch, save_results=results)

    with TestClient(main_module.app) as client:
        first = client.post("/api/detections/run")
        second = client.post("/api/detections/run")

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.json()["detections_persisted"] == 1
    assert second.json()["detections_persisted"] == 0


def test_indexer_connection_error_returns_502(monkeypatch):
    class FailingIndexerClient:
        closed = False

        def __init__(self):
            self.__class__.closed = False

        async def get_alerts(self, size=100):
            raise httpx.ConnectError("Synthetic connection error")

        async def close(self):
            self.__class__.closed = True

    monkeypatch.setattr(
        main_module, "initialize_database", lambda: None
    )
    monkeypatch.setattr(
        detections_module, "IndexerClient", FailingIndexerClient
    )

    with TestClient(main_module.app) as client:
        response = client.post("/api/detections/run")

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Erreur de communication avec Wazuh Indexer."
    )
    assert FailingIndexerClient.closed is True
