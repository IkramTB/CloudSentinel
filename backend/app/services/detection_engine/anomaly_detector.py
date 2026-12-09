from math import isfinite
from statistics import median
from typing import Any


class RobustAnomalyDetector:
    """
    Détection statistique basée sur la médiane et le MAD.

    Les échantillons de référence doivent représenter un comportement
    historique suffisamment fiable.
    """

    def __init__(
        self,
        min_samples: int = 8,
        threshold: float = 3.5,
    ):
        if min_samples < 3:
            raise ValueError("min_samples must be at least 3")
        if threshold <= 0:
            raise ValueError("threshold must be positive")

        self.min_samples = min_samples
        self.threshold = threshold
        self.baseline: dict[str, dict[str, float]] = {}

    def fit(
        self,
        samples: list[dict[str, float]],
    ) -> "RobustAnomalyDetector":
        if len(samples) < self.min_samples:
            raise ValueError(
                f"At least {self.min_samples} baseline samples are required"
            )

        features = set(samples[0])
        if not features:
            raise ValueError("Baseline samples cannot be empty")

        if any(set(sample) != features for sample in samples):
            raise ValueError("All samples must contain the same features")

        self.baseline = {}

        for feature in sorted(features):
            values = [float(sample[feature]) for sample in samples]

            if not all(isfinite(value) for value in values):
                raise ValueError(f"Non-finite baseline value: {feature}")

            center = median(values)
            mad = median([abs(value - center) for value in values])

            self.baseline[feature] = {
                "median": center,
                "mad": mad,
            }

        return self

    def score(
        self,
        sample: dict[str, float],
    ) -> dict[str, Any]:
        if not self.baseline:
            return {
                "status": "insufficient_baseline",
                "is_anomaly": False,
                "anomaly_score": None,
                "max_modified_z_score": None,
                "details": [],
            }

        details = []

        for feature, reference in self.baseline.items():
            if feature not in sample:
                continue

            value = float(sample[feature])
            if not isfinite(value):
                raise ValueError(f"Non-finite sample value: {feature}")

            center = reference["median"]
            mad = reference["mad"]

            if mad == 0:
                deviation = 0.0 if value == center else float("inf")
            else:
                deviation = 0.6745 * abs(value - center) / mad

            details.append({
                "feature": feature,
                "value": value,
                "baseline_median": center,
                "modified_z_score": (
                    deviation if isfinite(deviation) else None
                ),
                "is_anomalous": deviation >= self.threshold,
            })

        if not details:
            return {
                "status": "no_comparable_features",
                "is_anomaly": False,
                "anomaly_score": None,
                "max_modified_z_score": None,
                "details": [],
            }

        max_deviation = max(
            (
                float("inf")
                if item["modified_z_score"] is None
                and item["is_anomalous"]
                else item["modified_z_score"] or 0.0
            )
            for item in details
        )

        anomaly_score = (
            1.0
            if not isfinite(max_deviation)
            else min(1.0, max_deviation / (self.threshold * 2))
        )

        is_anomaly = max_deviation >= self.threshold

        return {
            "status": "evaluated",
            "is_anomaly": is_anomaly,
            "anomaly_score": round(anomaly_score, 4),
            "max_modified_z_score": (
                max_deviation if isfinite(max_deviation) else None
            ),
            "details": details,
        }
