import json
from pathlib import Path
from typing import Any


RULES_DIR = (
    Path(__file__).resolve().parents[4]
    / "detection_engine"
    / "rules"
)


class RuleEngine:

    def __init__(self, rules_dir: Path = RULES_DIR):
        self.rules_dir = rules_dir
        self.rules = self._load_rules()

    def _load_rules(self) -> list[dict[str, Any]]:
        loaded_rules = []

        for file_path in sorted(self.rules_dir.glob("*.json")):
            with file_path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            loaded_rules.extend(data.get("rules", []))

        return loaded_rules

    def get_enabled_rules(self) -> list[dict[str, Any]]:
        return [
            rule for rule in self.rules
            if rule.get("enabled", False)
        ]

    def evaluate_event(
        self,
        event: dict[str, Any]
    ) -> list[dict[str, Any]]:

        detections = []

        event_details = event.get("event", {})

        for rule in self.get_enabled_rules():
            conditions = rule.get("conditions", {})

            if (
                conditions.get("event_type") is not None
                and str(event_details.get("event_type"))
                != str(conditions["event_type"])
            ):
                continue

            if (
                conditions.get("event_family") is not None
                and event_details.get("family")
                != conditions["event_family"]
            ):
                continue

            if (
                conditions.get("rule_id") is not None
                and str(event_details.get("rule_id"))
                != str(conditions["rule_id"])
            ):
                continue

            if (
                conditions.get("event_action") is not None
                and event_details.get("event_action")
                != conditions["event_action"]
            ):
                continue

            detections.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "risk_score": rule["risk_score"],
                "mitre": rule.get("mitre", {}),
                "status": (
                    "correlation_required"
                    if conditions.get("minimum_occurrences")
                    else "candidate"
                ),
                "message": rule["description"]
            })

        return detections
