
from datetime import datetime, timezone
from typing import Any
import hashlib

AUTH_RULE_SCORE = 75


class CorrelationEngine:
    """
    Corrèle les échecs d'authentification Windows
    sur une fenêtre temporelle configurable.
    """

    def __init__(
        self,
        minimum_occurrences: int = 5,
        time_window_seconds: int = 300
    ):
        if minimum_occurrences < 1:
            raise ValueError("minimum_occurrences doit être positif.")

        if time_window_seconds < 1:
            raise ValueError("time_window_seconds doit être positif.")

        self.minimum_occurrences = minimum_occurrences
        self.time_window_seconds = time_window_seconds

    @staticmethod
    def _parse_timestamp(value: str) -> datetime:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Timestamp absent ou invalide.")

        try:
            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError(
                f"Timestamp invalide : {value}"
            ) from exc

        if timestamp.tzinfo is None:
            raise ValueError(
                "Le timestamp doit contenir un fuseau horaire."
            )

        return timestamp.astimezone(timezone.utc)
    def correlate_events(
        self,
        events: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:

        groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}

        for event in events:
            details = event.get("event", {})

            event_type = str(details.get("event_type"))

            if event_type == "4625":
                family = "windows"
            elif (
                event_type == "50512"
                and details.get("family") == "postgresql"
            ):
                family = "postgresql"
            else:
                continue

            agent_id = event.get("agent", {}).get("id")
            username = details.get("username")
            timestamp = event.get("timestamp")

            if not agent_id or not username or not timestamp:
                continue

            if family == "postgresql":
                source_ip = details.get("source_ip")
                location = event.get("location")

                if not source_ip or not location:
                    continue

                key = (
                    family, str(agent_id), str(username),
                    str(source_ip), str(location)
                )
            else:
                key = (family, str(agent_id), str(username))
            groups.setdefault(key, []).append(event)

        detections = []

        for key, grouped_events in groups.items():
            family, agent_id, username = key[:3]

            rule_id = (
                "CS-DB-002"
                if family == "postgresql"
                else "CS-AUTH-001"
            )

            rule_name = (
                "Repeated PostgreSQL Authentication Failures"
                if family == "postgresql"
                else "Repeated Authentication Failures"
            )

            context = (
                f"{key[3]}|{key[4]}|"
                if family == "postgresql"
                else ""
            )

            valid_events = []

            for event in grouped_events:
                try:
                    parsed_time = self._parse_timestamp(
                        event["timestamp"]
                    )
                    valid_events.append((parsed_time, event))
                except (ValueError, TypeError, KeyError):
                    continue

            valid_events.sort(key=lambda item: item[0])

            left = 0

            while left < len(valid_events):

                start_time = valid_events[left][0]
                right = left

                while right < len(valid_events):
                    event_time = valid_events[right][0]

                    elapsed = (
                        event_time - start_time
                    ).total_seconds()

                    if elapsed > self.time_window_seconds:
                        break

                    right += 1

                matching = valid_events[left:right]

                if len(matching) >= self.minimum_occurrences:

                    matching_events = [
                        event for _, event in matching
                    ]

                    source_events = []
                    seen_ids = set()

                    for event in matching_events:
                        source_id = event.get("source_event_id")

                        if not source_id or source_id in seen_ids:
                            continue

                        seen_ids.add(source_id)

                        source_events.append({
                            "source_event_id": source_id,
                            "event_timestamp": event["timestamp"]
                        })

                    source_event_ids = [
                        item["source_event_id"]
                        for item in source_events
                    ]

                    first_seen = matching_events[0]["timestamp"]
                    last_seen = matching_events[-1]["timestamp"]

                    fingerprint_source = (
                        f"{rule_id}|{agent_id}|{username}|{context}"
                        f"{source_event_ids[0] if source_event_ids else first_seen}"
                    )

                    fingerprint = hashlib.sha256(
                        fingerprint_source.encode("utf-8")
                    ).hexdigest()

                    detections.append({
                        "fingerprint": fingerprint,
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "category": "authentication",
                        "severity": "high",
                        "risk_score": AUTH_RULE_SCORE,
                        "agent_id": agent_id,
                        "username": username,
                        "occurrence_count": len(matching_events),
                        "source_event_ids": source_event_ids,
                        "source_events": source_events,
                        "time_window_seconds": self.time_window_seconds,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "status": "open",
                        "message": (
                            f"{len(matching_events)} authentication "
                            f"failures detected for account {username}."
                        ),
                        "mitre": {
                            "technique_id": "T1110",
                            "technique_name": "Brute Force",
                            "tactic": "Credential Access"
                        }
                    })

                    left = right

                else:
                    left += 1

        return detections
