
import pytest

import app.services.database as database


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        tmp_path / "cloudsentinel_test.db",
    )

    database.initialize_database()
    return database.DATABASE_PATH


def make_detection(fingerprint="TEST-001|001|event-001"):
    return {
        "fingerprint": fingerprint,
        "rule_id": "TEST-001",
        "rule_name": "Synthetic test detection",
        "category": "file_integrity",
        "agent_id": "001",
        "username": "test-user",
        "severity": "medium",
        "risk_score": 45,
        "first_seen": "2026-12-07T10:00:00+00:00",
        "last_seen": "2026-12-07T10:00:00+00:00",
        "status": "open",
        "message": "Synthetic event for database testing",
        "mitre": [],
    }


def test_create_detection(temporary_database):
    result = database.save_detection(
        make_detection(),
        ["event-001"],
    )

    assert result["saved"] is True
    assert result["action"] == "created"
    assert result["new_events"] == 1

    items = database.list_detections()

    assert items["total"] == 1
    assert items["items"][0]["occurrence_count"] == 1


def test_duplicate_event_is_not_counted_twice(temporary_database):
    detection = make_detection()

    first = database.save_detection(detection, ["event-001"])
    second = database.save_detection(detection, ["event-001"])

    assert first["saved"] is True
    assert second["saved"] is False
    assert second["reason"] == "duplicate_events"

    items = database.list_detections()

    assert items["total"] == 1
    assert items["items"][0]["occurrence_count"] == 1


def test_new_event_updates_existing_detection(temporary_database):
    detection = make_detection()

    first = database.save_detection(detection, ["event-001"])
    second = database.save_detection(detection, ["event-002"])

    assert first["action"] == "created"
    assert second["action"] == "updated"
    assert second["new_events"] == 1

    items = database.list_detections()

    assert items["total"] == 1
    assert items["items"][0]["occurrence_count"] == 2


def test_same_source_event_can_belong_to_two_detections(
    temporary_database,
):
    first = database.save_detection(
        make_detection("RULE-A|001|event-001"),
        ["event-001"],
    )

    second = database.save_detection(
        make_detection("RULE-B|001|event-001"),
        ["event-001"],
    )

    assert first["saved"] is True
    assert second["saved"] is True

    items = database.list_detections()

    assert items["total"] == 2



def test_claim_new_ingestion_event(temporary_database):
    result = database.claim_ingestion_event(
        "wazuh-001",
        "2026-12-08T10:00:00+00:00",
    )

    assert result["claimed"] is True
    assert result["attempt_count"] == 1


def test_processed_event_cannot_be_claimed_again(temporary_database):
    database.claim_ingestion_event(
        "wazuh-002",
        "2026-12-08T10:00:00+00:00",
    )
    database.complete_ingestion_event(
        "wazuh-002",
        "2026-12-08T10:00:00+00:00",
    )

    result = database.claim_ingestion_event(
        "wazuh-002",
        "2026-12-08T10:00:00+00:00",
    )

    assert result["claimed"] is False
    assert result["reason"] == "already_processed"


def test_failed_event_can_be_retried(temporary_database):
    database.claim_ingestion_event(
        "wazuh-003",
        "2026-12-08T10:00:00+00:00",
    )
    database.fail_ingestion_event("wazuh-003", "Synthetic failure")

    result = database.claim_ingestion_event(
        "wazuh-003",
        "2026-12-08T10:00:00+00:00",
    )

    assert result["claimed"] is True
    assert result["attempt_count"] == 2


def test_recent_processing_event_is_not_claimed_twice(temporary_database):
    database.claim_ingestion_event(
        "wazuh-004",
        "2026-12-08T10:00:00+00:00",
    )

    result = database.claim_ingestion_event(
        "wazuh-004",
        "2026-12-08T10:00:00+00:00",
    )

    assert result["claimed"] is False
    assert result["reason"] == "already_processing"


def test_completion_updates_checkpoint(temporary_database):
    database.claim_ingestion_event(
        "wazuh-005",
        "2026-12-08T10:05:00+00:00",
    )
    database.complete_ingestion_event(
        "wazuh-005",
        "2026-12-08T10:05:00+00:00",
    )

    checkpoint = database.get_ingestion_checkpoint()

    assert checkpoint["last_event_timestamp"] == (
        "2026-12-08T10:05:00+00:00"
    )
    assert checkpoint["last_event_id"] == "wazuh-005"
    assert checkpoint["last_success_at"] is not None


def test_failed_event_does_not_advance_checkpoint(temporary_database):
    database.claim_ingestion_event(
        "wazuh-006",
        "2026-12-08T10:10:00+00:00",
    )
    database.fail_ingestion_event("wazuh-006", "Synthetic failure")

    checkpoint = database.get_ingestion_checkpoint()

    assert checkpoint["last_event_timestamp"] is None
    assert checkpoint["last_event_id"] is None

def make_pending_event(source_event_id, timestamp):
    return {
        "source_event_id": source_event_id,
        "timestamp": timestamp,
        "agent": {
            "id": "001",
            "name": "Windows-Agent",
        },
        "event": {
            "username": "test-user",
            "event_type": "4625",
        },
    }


def test_save_pending_correlation_event(temporary_database):
    event = make_pending_event(
        "event-001",
        "2026-12-09T10:00:00+00:00",
    )

    result = database.save_pending_correlation_event(event)

    assert result is True

    pending = database.list_pending_correlation_events()

    assert len(pending) == 1
    assert pending[0]["source_event_id"] == "event-001"


def test_duplicate_pending_event_is_ignored(temporary_database):
    event = make_pending_event(
        "event-001",
        "2026-12-09T10:00:00+00:00",
    )

    first = database.save_pending_correlation_event(event)
    second = database.save_pending_correlation_event(event)

    assert first is True
    assert second is False

    pending = database.list_pending_correlation_events()

    assert len(pending) == 1


def test_pending_events_can_be_consumed(temporary_database):
    events = [
        make_pending_event(
            f"event-{i:03d}",
            f"2026-12-09T10:{i:02d}:00+00:00",
        )
        for i in range(1, 6)
    ]

    for event in events:
        database.save_pending_correlation_event(event)

    pending = database.list_pending_correlation_events()

    assert len(pending) == 5

    consumed = database.mark_correlation_events_consumed(
        [event["source_event_id"] for event in pending]
    )

    assert consumed == 5

    assert database.list_pending_correlation_events() == []


def test_pending_events_can_be_filtered(temporary_database):
    event_a = make_pending_event(
        "event-001",
        "2026-12-09T10:00:00+00:00",
    )

    event_b = make_pending_event(
        "event-002",
        "2026-12-09T10:01:00+00:00",
    )

    event_b["agent"]["id"] = "002"
    event_b["event"]["username"] = "another-user"

    database.save_pending_correlation_event(event_a)
    database.save_pending_correlation_event(event_b)

    result = database.list_pending_correlation_events(
        agent_id="001",
        username="test-user",
    )

    assert len(result) == 1
    assert result[0]["source_event_id"] == "event-001"


def test_invalid_pending_event_is_rejected(temporary_database):
    with pytest.raises(ValueError):
        database.save_pending_correlation_event({
            "source_event_id": "event-001",
            "timestamp": "2026-12-09T10:00:00+00:00",
            "agent": None,
            "event": None,
        })
