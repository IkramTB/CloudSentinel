from datetime import datetime, timedelta, timezone

from app.services.detection_engine.correlation_engine import (
    CorrelationEngine
)


def create_event(index: int, minutes: int = 0):
    timestamp = (
        datetime.now(timezone.utc)
        - timedelta(minutes=minutes)
        + timedelta(seconds=index * 10)
    )

    return {
        "timestamp": timestamp.isoformat(),
        "agent": {
            "id": "001",
            "name": "CloudSentinel-Windows"
        },
        "event": {
            "event_type": "4625",
            "username": "test_user"
        }
    }


def test_detect_five_failures():
    engine = CorrelationEngine()

    events = [create_event(i) for i in range(5)]
    detections = engine.correlate_events(events)

    assert len(detections) == 1
    assert detections[0]["status"] == "open"
    assert detections[0]["occurrence_count"] == 5


def test_no_detection_below_threshold():
    engine = CorrelationEngine()

    events = [create_event(i) for i in range(4)]
    detections = engine.correlate_events(events)

    assert len(detections) == 0


def test_ignore_other_event_types():
    engine = CorrelationEngine()

    events = [
        {
            **create_event(i),
            "event": {
                "event_type": "4624",
                "username": "test_user"
            }
        }
        for i in range(5)
    ]

    detections = engine.correlate_events(events)

    assert len(detections) == 0
