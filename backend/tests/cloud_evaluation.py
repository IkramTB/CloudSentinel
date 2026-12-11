"""Expérience synthétique, reproductible avec Python standard et le moteur existant."""
import json
from statistics import median
from time import perf_counter

from app.services.advanced_detection import features, signature
from app.services.detection_engine.anomaly_detector import RobustAnomalyDetector


def window(count, action):
    return [{"service": "s3", "event_type": action, "outcome": "success", "resource_id": "fixture"}
            for _ in range(count)]


def measure(expected, predicted):
    tp = sum(label and prediction for label, prediction in zip(expected, predicted))
    fp = sum(not label and prediction for label, prediction in zip(expected, predicted))
    fn = sum(label and not prediction for label, prediction in zip(expected, predicted))
    tn = len(expected) - tp - fp - fn
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=precision, recall=recall,
                f1=2 * precision * recall / (precision + recall) if precision + recall else 0)


def experiment():
    calibration = [window(count, "GetBucketLocation") for count in (1, 2, 1, 2, 1, 2, 1, 2)]
    evaluation = [
        ("routine", False, window(2, "GetBucketLocation")),
        ("backup_planifie", False, window(12, "GetBucketLocation")),
        ("changement_autorise", False, window(1, "PutBucketPolicy")),
        ("action_sensible_inattendue", True, window(1, "PutBucketPolicy")),
        ("volume_inattendu", True, window(12, "GetBucketLocation")),
        ("signal_absent", True, window(2, "GetBucketLocation")),
    ]
    model = RobustAnomalyDetector().fit([features(events) for events in calibration])

    def predict():
        return [(any(signature(e) for e in events), model.score(features(events))["is_anomaly"])
                for _, _, events in evaluation]

    outputs = predict()
    labels = [label for _, label, _ in evaluation]
    timings = []
    for _ in range(100):
        start = perf_counter()
        predict()
        timings.append((perf_counter() - start) * 1000)
    return {
        "provenance": "synthetic", "baseline_windows": len(calibration),
        "rows": [dict(scenario=name, label=label, signature=rule, anomaly=anomaly, combined=rule or anomaly)
                 for (name, label, _), (rule, anomaly) in zip(evaluation, outputs)],
        "signature": measure(labels, [rule for rule, _ in outputs]),
        "anomaly": measure(labels, [anomaly for _, anomaly in outputs]),
        "combined": measure(labels, [rule or anomaly for rule, anomaly in outputs]),
        "median_ms_for_six_windows": round(median(timings), 5),
    }


if __name__ == "__main__":
    print(json.dumps(experiment(), indent=2))
