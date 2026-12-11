
import httpx
import pytest
from fastapi.testclient import TestClient

import app.main as main_module
import app.api.detections as detections_module
import app.services.database as database


@pytest.fixture
def temporary_api_database(tmp_path, monkeypatch):
    """Isole SQLite avant que TestClient initialise le schéma."""
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "cloudsentinel_api.db")


def use_fake_indexer(monkeypatch):
    """Fournit une alerte Wazuh stable pour tester le moteur réel."""

    class FakeIndexerClient:
        instances = []

        def __init__(self):
            self.closed = False
            self.__class__.instances.append(self)

        async def iter_alert_pages(self, page_size=100):
            """Simule la récupération d'une page d'alertes Wazuh."""
            yield {
                "hits": {
                    "total": {"value": 1},
                    "hits": [
                        {
                            "_id": "event-001",
                            "_source": {
                                "@timestamp": "2026-12-07T10:00:00Z",
                                "rule": {
                                    "id": "751",
                                    "groups": ["syscheck", "syscheck_registry", "deleted"],
                                },
                                "agent": {
                                    "id": "001",
                                    "name": "CloudSentinel-Test",
                                },
                            },
                        }
                    ],
                }
            }

        async def close(self):
            self.closed = True

    monkeypatch.setattr(detections_module, "IndexerClient", FakeIndexerClient)
    return FakeIndexerClient


def test_get_detections(monkeypatch):
    """Vérifie la récupération des détections enregistrées."""

    monkeypatch.setattr(
        main_module,
        "initialize_database",
        lambda: None,
    )

    expected = {
        "total": 1,
        "returned": 1,
        "limit": 50,
        "offset": 0,
        "items": [
            {
                "id": 1,
                "rule_id": "TEST-001",
            }
        ],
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


def test_run_detection_with_fake_indexer(monkeypatch, temporary_api_database):
    """Vérifie l'exécution complète du moteur de détection."""

    fake_client = use_fake_indexer(monkeypatch)

    with TestClient(main_module.app) as client:
        response = client.post(
            "/api/detections/run?size=10"
        )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "success"
    assert data["alerts_analyzed"] == 1
    assert data["detections_generated"] == 1
    assert data["detections_persisted"] == 1

    stored = database.list_detections()
    assert stored["total"] == 1
    assert stored["items"][0]["rule_id"] == "CS-FIM-001"

    # Vérifie que le client Indexer a bien été fermé.
    assert len(fake_client.instances) == 1
    assert fake_client.instances[0].closed is True


def test_run_detection_idempotency_response(monkeypatch, temporary_api_database):
    """Vérifie que les événements dupliqués ne sont pas persistés."""

    use_fake_indexer(monkeypatch)

    with TestClient(main_module.app) as client:
        first = client.post("/api/detections/run")
        second = client.post("/api/detections/run")

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.json()["detections_persisted"] == 1
    assert second.json()["detections_persisted"] == 0
    assert second.json()["persistence_results"][0]["reason"] == "duplicate_events"

    stored = database.list_detections()
    assert stored["total"] == 1
    assert stored["items"][0]["occurrence_count"] == 1


def test_indexer_connection_error_returns_502(monkeypatch):
    """Vérifie la gestion d'une erreur de connexion à l'Indexer."""

    class FailingIndexerClient:
        closed = False

        def __init__(self):
            self.__class__.closed = False

        async def iter_alert_pages(self, page_size=100):
            raise httpx.ConnectError(
                "Synthetic connection error"
            )
            yield {}

        async def close(self):
            self.__class__.closed = True

    monkeypatch.setattr(
        main_module,
        "initialize_database",
        lambda: None,
    )

    monkeypatch.setattr(
        detections_module,
        "IndexerClient",
        FailingIndexerClient,
    )

    with TestClient(main_module.app) as client:
        response = client.post("/api/detections/run")

    assert response.status_code == 502

    assert response.json()["detail"] == (
        "Erreur de communication avec Wazuh Indexer."
    )

    # Vérifie que le client est fermé même après une erreur.
    assert FailingIndexerClient.closed is True

def test_persistent_correlation_across_two_api_runs(
    temporary_api_database,
    monkeypatch,
):
    """
    Vérifie la corrélation persistante entre deux appels API :
    3 événements au premier appel + 2 au deuxième.
    Le moteur réel doit détecter les 5 échecs de connexion.
    """

    # ---------------------------------------------------------
    # 2. PRÉPARATION DES DEUX LOTS D'ÉVÉNEMENTS
    # ---------------------------------------------------------

    batches = [
        [
            {
                "_id": f"event-{i:03d}",
                "_source": {
                    "timestamp": (
                        f"2026-12-09T10:0{i}:00+00:00"
                    ),
                },
            }
            for i in range(3)
        ],
        [
            {
                "_id": f"event-{i:03d}",
                "_source": {
                    "timestamp": (
                        f"2026-12-09T10:0{i}:00+00:00"
                    ),
                },
            }
            for i in range(3, 5)
        ],
    ]

    # ---------------------------------------------------------
    # 3. FAUX INDEXER : 3 ÉVÉNEMENTS PUIS 2 ÉVÉNEMENTS
    # ---------------------------------------------------------

    class FakeIndexerClient:
        instances = []
        batch_index = 0

        def __init__(self):
            self.closed = False

            self.batch = batches[
                self.__class__.batch_index
            ]

            self.__class__.batch_index += 1
            self.__class__.instances.append(self)

        async def iter_alert_pages(self, page_size=100):
            yield {
                "hits": {
                    "total": {
                        "value": len(self.batch)
                    },
                    "hits": self.batch,
                }
            }

        async def close(self):
            self.closed = True

    monkeypatch.setattr(
        detections_module,
        "IndexerClient",
        FakeIndexerClient,
    )

    # ---------------------------------------------------------
    # 4. FAUX MOTEUR DE RÈGLES
    # ---------------------------------------------------------

    class FakeRuleEngine:
        def evaluate_event(self, event):
            return [
                {
                    "rule_id": "CS-AUTH-001",
                    "rule_name": "Repeated Authentication Failures",
                    "category": "authentication",
                    "severity": "high",
                    "status": "correlation_required",
                    "message": "Authentication failure candidate",
                    "mitre": [],
                    "risk_score": 75,
                }
            ]

    monkeypatch.setattr(
        detections_module,
        "RuleEngine",
        FakeRuleEngine,
    )

    # ---------------------------------------------------------
    # 5. CONSERVATION DU VRAI MOTEUR DE CORRÉLATION
    # ---------------------------------------------------------

    # Ne pas remplacer CorrelationEngine :
    # on veut tester son véritable algorithme.

    # ---------------------------------------------------------
    # 6. SIMULATION DE LA NORMALISATION
    # ---------------------------------------------------------

    def fake_normalize_alert(alert):
        return {
            "timestamp": alert["_source"]["timestamp"],
            "agent": {
                "id": "001",
                "name": "Windows-Test-Agent",
            },
            "event": {
                "event_type": "4625",
                "username": "admin",
            },
        }

    monkeypatch.setattr(
        detections_module,
        "normalize_alert",
        fake_normalize_alert,
    )

    # ---------------------------------------------------------
    # 7. FAUX CALCULATEUR DE RISQUE
    # ---------------------------------------------------------

    class FakeRiskScorer:
        FORMULA_VERSION = "integration-test"

        def score(
            self,
            detection,
            anomaly_score=0.0,
            asset_criticality="unknown",
        ):
            return {
                "risk_score": 85,
                "risk_level": "high",
            }

    monkeypatch.setattr(
        detections_module,
        "RiskScorer",
        FakeRiskScorer,
    )

    # ---------------------------------------------------------
    # 8. PREMIER ET DEUXIÈME APPEL API
    # ---------------------------------------------------------

    with TestClient(main_module.app) as client:

        first_response = client.post(
            "/api/detections/run?size=10"
        )

        assert first_response.status_code == 200

        first_data = first_response.json()

        # Premier appel : 3 événements.
        assert first_data["candidate_events"] == 3
        assert first_data["pending_events_saved"] == 3
        assert first_data["pending_events_available"] == 3
        assert first_data["detections_generated"] == 0

        assert len(
            database.list_pending_correlation_events()
        ) == 3

        second_response = client.post(
            "/api/detections/run?size=10"
        )

        assert second_response.status_code == 200

        second_data = second_response.json()

        # Deuxième appel : 2 nouveaux événements.
        assert second_data["candidate_events"] == 2
        assert second_data["pending_events_saved"] == 2

        # Les 5 événements sont disponibles pour corrélation.
        assert second_data["pending_events_available"] == 5

        # Le moteur réel détecte le brute force.
        assert second_data["detections_generated"] == 1
        assert second_data["detections_persisted"] == 1

        assert second_data["correlation_events_consumed"] == 5

        # Vérification du résultat de corrélation.
        detection = second_data["detections"][0]

        assert detection["rule_id"] == "CS-AUTH-001"
        assert detection["occurrence_count"] == 5
        assert detection["username"] == "admin"

    # ---------------------------------------------------------
    # 9. VÉRIFICATION DE LA BASE DE DONNÉES
    # ---------------------------------------------------------

    # Tous les événements ont été consommés.
    assert database.list_pending_correlation_events() == []

    # Une seule détection a été persistée.
    stored_detections = database.list_detections()

    assert stored_detections["total"] == 1

    stored_detection = stored_detections["items"][0]

    assert stored_detection["rule_id"] == "CS-AUTH-001"
    assert stored_detection["occurrence_count"] == 5

    # Les deux clients Indexer ont été fermés.
    assert len(FakeIndexerClient.instances) == 2

    assert all(
        instance.closed
        for instance in FakeIndexerClient.instances
    )
