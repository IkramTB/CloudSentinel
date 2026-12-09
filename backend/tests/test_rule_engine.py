from app.services.detection_engine.rule_engine import RuleEngine


def create_event(event_type, family, rule_id, action):
    return {
        "agent": {
            "id": "001",
            "name": "CloudSentinel-Windows",
        },
        "event": {
            "event_type": event_type,
            "family": family,
            "rule_id": rule_id,
            "event_action": action,
            "username": "test_user",
        },
    }


def test_load_three_enabled_rules():
    engine = RuleEngine()

    assert len(engine.rules) == 3
    assert len(engine.get_enabled_rules()) == 3


def test_detect_authentication_failures():
    engine = RuleEngine()

    event = create_event(
        event_type="4625",
        family="windows_event",
        rule_id="60122",
        action="logon_failure",
    )

    results = engine.evaluate_event(event)

    assert len(results) == 1
    assert results[0]["rule_id"] == "CS-AUTH-001"
    assert results[0]["status"] == "correlation_required"


def test_detect_registry_value_deletion():
    engine = RuleEngine()

    event = create_event(
        event_type="registry_fim",
        family="fim",
        rule_id="751",
        action="deleted",
    )

    results = engine.evaluate_event(event)

    assert len(results) == 1
    assert results[0]["rule_id"] == "CS-FIM-001"
    assert results[0]["status"] == "candidate"


def test_detect_registry_integrity_modification():
    engine = RuleEngine()

    event = create_event(
        event_type="registry_fim",
        family="fim",
        rule_id="594",
        action="modified",
    )

    results = engine.evaluate_event(event)

    assert len(results) == 1
    assert results[0]["rule_id"] == "CS-FIM-002"


def test_ignore_unmatched_event():
    engine = RuleEngine()

    event = create_event(
        event_type="4624",
        family="windows_event",
        rule_id="60106",
        action="logon_success",
    )

    results = engine.evaluate_event(event)

    assert results == []
