
from datetime import datetime, timezone
from typing import Any
import re


def normalize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    source = alert.get("_source", alert)

    agent = source.get("agent", {})
    rule = source.get("rule", {})
    mitre = rule.get("mitre", {})

    # Windows Event Logs
    data = source.get("data", {})
    win = data.get("win", {})
    eventdata = win.get("eventdata", {})
    system = win.get("system", {})

    # File Integrity Monitoring
    syscheck = source.get("syscheck", {})
    groups = rule.get("groups", [])

    timestamp = (
        source.get("@timestamp")
        or source.get("timestamp")
    )

    if not timestamp:
        raise ValueError(
            "Alerte Wazuh invalide : timestamp absent."
        )

    try:
        parsed_timestamp = datetime.fromisoformat(
            str(timestamp).replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError(
            f"Timestamp Wazuh invalide : {timestamp}"
        ) from exc

    if parsed_timestamp.tzinfo is None:
        raise ValueError(
            "Timestamp Wazuh invalide : fuseau horaire absent."
        )
    windows_event_id = system.get("eventID")
    event_id = str(windows_event_id) if windows_event_id else None

    # Identification de la famille d'événement
    if event_id:
        event_family = "windows_event"
        event_type = event_id
    elif (
        str(rule.get("id")) == "50512"
        and "postgresql_log" in groups
    ):
        event_family = "postgresql"
        event_type = "50512"
    elif "syscheck" in groups:
        event_family = "fim"
        event_type = (
            "registry_fim"
            if "syscheck_registry" in groups
            else "file_fim"
        )
    else:
        event_family = "other"
        event_type = str(rule.get("id", "unknown"))

    # Identification de l'action FIM
    fim_event = str(syscheck.get("event", "")).lower()

    if "deleted" in groups:
        event_action = "deleted"
    elif "added" in groups:
        event_action = "added"
    elif "modified" in groups:
        event_action = "modified"
    else:
        event_action = fim_event or "unknown"

    # Actions des événements Windows
    windows_action = {
        "4624": "logon_success",
        "4634": "logoff",
        "4625": "logon_failure",
    }.get(event_id, "unknown")

    windows_outcome = {
        "4624": "success",
        "4634": "success",
        "4625": "failure",
    }.get(event_id, "unknown")

    # Identités Windows : sujet et cible séparés
    subject_username = eventdata.get("subjectUserName")
    target_username = eventdata.get("targetUserName")

    # Compatibilité avec le moteur de règles existant
    username = target_username or subject_username
    source_ip = eventdata.get("ipAddress")

    if event_family == "postgresql":
        full_log = str(source.get("full_log", ""))

        account = re.search(
            r'authentication failed for user "([^"]+)"',
            full_log
        )

        host = re.search(
            r"^\[[^\]]+\]\s+(\S+):\s+FATAL:",
            full_log
        )

        username = account.group(1) if account else None
        target_username = username
        source_ip = host.group(1) if host else None
        event_action = "logon_failure"
        windows_outcome = "failure"


    return {
        "event_id": source.get("id") or alert.get("_id"),
        "timestamp": timestamp,
        "source": "wazuh",

        "agent": {
            "id": agent.get("id"),
            "name": agent.get("name"),
            "ip": agent.get("ip"),
        },

        "event": {
            "family": event_family,
            "event_type": event_type,
            "rule_id": str(rule.get("id", "")),
            "description": rule.get(
                "description",
                "Unknown event"
            ),
            "level": int(rule.get("level", 0)),
            "groups": groups,

            # Identités Windows
            "username": username,
            "subject_username": subject_username,
            "subject_domain": eventdata.get("subjectDomainName"),
            "subject_user_sid": eventdata.get("subjectUserSid"),
            "target_username": target_username,
            "target_domain": eventdata.get("targetDomainName"),
            "target_user_sid": eventdata.get("targetUserSid"),

            # Informations de connexion Windows
            "logon_type": eventdata.get("logonType"),
            "authentication_package": eventdata.get(
                "authenticationPackageName"
            ),
            "target_logon_id": eventdata.get("targetLogonId"),

            # Informations système Windows
            "computer": system.get("computer"),
            "provider_name": system.get("providerName"),
            "channel": system.get("channel"),
            "severity_value": system.get("severityValue"),
            "event_message": system.get("message"),

            # Processus et réseau
            "process_name": eventdata.get("processName"),
            "process_id": eventdata.get("processId"),
            "source_ip": source_ip,

            # Action et résultat
            "event_action": (
                windows_action
                if event_family == "windows_event"
                else event_action
            ),
            "event_outcome": windows_outcome,

            # File Integrity Monitoring
            "resource_path": syscheck.get("path"),
            "resource_name": syscheck.get("value_name"),
            "fim_mode": syscheck.get("mode"),
            "changed_attributes": syscheck.get(
                "changed_attributes", []
            ),
            "architecture": syscheck.get("arch"),
        },

        "mitre": {
            "techniques": mitre.get("id", []),
            "tactics": mitre.get("tactic", []),
        },

        "location": source.get("location"),
        "raw_event": source,
    }
