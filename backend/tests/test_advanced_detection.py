import pytest

from app.services.detection_engine.risk_scorer import RiskScorer
from app.services.detection_engine.anomaly_detector import (
    RobustAnomalyDetector,
)


def test_risk_score_is_bounded():
    scorer = RiskScorer()

    result = scorer.score({
        "severity": "high",
        "risk_score": 75,
        "occurrence_count": 5,
    })

    assert 0 <= result["risk_score"] <= 100
    assert result["risk_level"] in {
        "low", "medium", "high", "critical"
    }
    assert result["formula_version"] == scorer.FORMULA_VERSION


def test_risk_score_increases_with_occurrences():
    scorer = RiskScorer()

    detection = {
        "severity": "medium",
        "risk_score": 50,
        "occurrence_count": 1,
    }

    first = scorer.score(detection)

    detection["occurrence_count"] = 5
    second = scorer.score(detection)

    assert second["risk_score"] > first["risk_score"]


def test_risk_score_rejects_invalid_anomaly_score():
    with pytest.raises(ValueError):
        RiskScorer().score(
            {"severity": "high", "risk_score": 70},
            anomaly_score=1.5,
        )


def test_anomaly_detector_requires_baseline():
    detector = RobustAnomalyDetector(min_samples=8)

    result = detector.score({"requests": 100})

    assert result["status"] == "insufficient_baseline"
    assert result["is_anomaly"] is False


def test_anomaly_detector_identifies_extreme_value():
    baseline = [
        {"requests": value}
        for value in [10, 11, 10, 12, 11, 10, 12, 11, 10, 11]
    ]

    detector = RobustAnomalyDetector()
    detector.fit(baseline)

    result = detector.score({"requests": 100})

    assert result["status"] == "evaluated"
    assert result["is_anomaly"] is True
    assert result["anomaly_score"] > 0


def test_anomaly_detector_accepts_normal_value():
    baseline = [
        {"requests": value}
        for value in [10, 11, 10, 12, 11, 10, 12, 11, 10, 11]
    ]

    detector = RobustAnomalyDetector()
    detector.fit(baseline)

    result = detector.score({"requests": 11})

    assert result["is_anomaly"] is False


def test_anomaly_detector_rejects_insufficient_training_data():
    detector = RobustAnomalyDetector(min_samples=8)

    with pytest.raises(ValueError):
        detector.fit([{"requests": 10}, {"requests": 11}])


def test_anomaly_detector_rejects_inconsistent_features():
    detector = RobustAnomalyDetector(min_samples=3)

    samples = [
        {"requests": 10},
        {"requests": 11, "connections": 2},
        {"requests": 12},
    ]

    with pytest.raises(ValueError):
        detector.fit(samples)
