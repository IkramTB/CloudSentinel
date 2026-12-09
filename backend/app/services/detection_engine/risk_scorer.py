from typing import Any
from math import isfinite


class RiskScorer:
    """Calcul explicable et versionné du risque."""

    SEVERITY_WEIGHTS = {
        "low": 20,
        "medium": 45,
        "high": 70,
        "critical": 90,
    }

    ASSET_CRITICALITY_BONUS = {
        "unknown": 0,
        "low": 0,
        "medium": 2,
        "high": 5,
        "critical": 8,
    }

    FORMULA_VERSION = "1.1"

    def score(
        self,
        detection: dict[str, Any],
        anomaly_score: float = 0.0,
        asset_criticality: str = "unknown",
    ) -> dict[str, Any]:

        severity = str(detection.get("severity", "low")).lower()
        if severity not in self.SEVERITY_WEIGHTS:
            raise ValueError(f"Unsupported severity: {severity}")

        anomaly_score = float(anomaly_score)
        if not isfinite(anomaly_score) or not 0 <= anomaly_score <= 1:
            raise ValueError("anomaly_score must be between 0 and 1")

        criticality = str(asset_criticality).lower()
        if criticality not in self.ASSET_CRITICALITY_BONUS:
            raise ValueError(f"Unsupported asset criticality: {criticality}")

        rule_score = float(detection.get("risk_score", 0))
        if not isfinite(rule_score) or not 0 <= rule_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")

        occurrences = int(detection.get("occurrence_count", 1))
        if occurrences < 1:
            raise ValueError("occurrence_count must be at least 1")

        severity_score = self.SEVERITY_WEIGHTS[severity]
        base_score = 0.70 * rule_score + 0.30 * severity_score
        occurrence_bonus = min(10.0, (occurrences - 1) * 1.5)
        anomaly_bonus = anomaly_score * 15.0
        asset_bonus = self.ASSET_CRITICALITY_BONUS[criticality]

        final_score = round(
            min(100.0, base_score + occurrence_bonus
                + anomaly_bonus + asset_bonus),
            2,
        )

        if final_score >= 85:
            risk_level = "critical"
        elif final_score >= 70:
            risk_level = "high"
        elif final_score >= 40:
            risk_level = "medium"
        else:
            risk_level = "low"

        return {
            "risk_score": final_score,
            "risk_level": risk_level,
            "formula_version": self.FORMULA_VERSION,
            "factors": {
                "rule_score": round(rule_score, 2),
                "severity_score": severity_score,
                "occurrence_bonus": round(occurrence_bonus, 2),
                "anomaly_bonus": round(anomaly_bonus, 2),
                "asset_criticality_bonus": asset_bonus,
                "asset_criticality": criticality,
            },
        }
