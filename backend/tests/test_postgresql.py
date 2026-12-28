
from datetime import datetime, timezone, timedelta

from app.services.detection_engine.normalizer import normalize_alert
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.detection_engine.correlation_engine import CorrelationEngine


def make_event(i, ip="127.0.0.1", location="postgresql-lab"):
    timestamp = (
        datetime(2026, 12, 27, tzinfo=timezone.utc)
        + timedelta(seconds=i)
    ).isoformat()

    alert = {
        "id": f"postgres-{i}",
        "timestamp": timestamp,
        "agent": {"id": "000", "name": "wazuh"},
        "location": location,
        "rule": {
            "id": "50512",
            "level": 9,
            "groups": [
                "postgresql_log",
                "authentication_failed"
            ]
        },
        "full_log": (
            f"[2026-12-27 00:00:00.000 UTC] {ip}: "
            'FATAL:  password authentication failed '
            'for user "cloudsentinel_lab"'
        )
    }

    event = normalize_alert(alert)
    event["source_event_id"] = f"postgres-{i}"
    return event


def test_postgresql_normalization():
    event = make_event(1)["event"]
    assert event["family"] == "postgresql"
    assert event["event_type"] == "50512"
    assert event["username"] == "cloudsentinel_lab"
    assert event["source_ip"] == "127.0.0.1"
    assert event["event_outcome"] == "failure"
    assert event["event_action"] == "logon_failure"


def test_postgresql_rules():
    results = RuleEngine().evaluate_event(make_event(1))
    rules = {r["rule_id"]: r for r in results}
    assert rules["CS-DB-001"]["status"] == "candidate"
    assert rules["CS-DB-002"]["status"] == "correlation_required"


def test_postgresql_correlation():
    events = [make_event(i) for i in range(5)]
    results = CorrelationEngine().correlate_events(events)
    assert len(results) == 1
    assert results[0]["rule_id"] == "CS-DB-002"
    assert results[0]["occurrence_count"] == 5


def test_postgresql_below_threshold():
    events = [make_event(i) for i in range(4)]
    assert CorrelationEngine().correlate_events(events) == []


def test_postgresql_source_isolation():
    events = [
        make_event(i, ip=f"192.0.2.{i+1}")
        for i in range(5)
    ]
    assert CorrelationEngine().correlate_events(events) == []


def test_postgresql_location_isolation():
    events = [
        make_event(i, location=f"lab-{i}")
        for i in range(5)
    ]
    assert CorrelationEngine().correlate_events(events) == []


def test_postgresql_windows_isolation():
    events = [make_event(i) for i in range(3)]

    for i in range(3, 5):
        event = make_event(i)
        event["event"]["family"] = "windows_event"
        event["event"]["event_type"] = "4625"
        events.append(event)

    assert CorrelationEngine().correlate_events(events) == []
