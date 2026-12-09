from app.services.detection_engine.normalizer import normalize_alert


def create_windows_alert(event_id, eventdata=None, system=None):
    return {
        "_id": f"test-{event_id}",
        "_source": {
            "@timestamp": "2026-12-08T10:00:00Z",
            "agent": {
                "id": "001",
                "name": "CloudSentinel-Windows",
                "ip": "127.0.0.1",
            },
            "rule": {
                "id": "60106",
                "description": "Windows event test",
                "level": 3,
                "groups": ["windows"],
                "mitre": {
                    "id": [],
                    "tactic": [],
                },
            },
            "data": {
                "win": {
                    "system": {
                        "eventID": str(event_id),
                        "computer": "DESKTOP-IHHCJPP",
                        **(system or {}),
                    },
                    "eventdata": eventdata or {},
                }
            },
        },
    }


def test_normalize_windows_4624():
    alert = create_windows_alert(
        "4624",
        eventdata={
            "subjectUserName": "DESKTOP-IHHCJPP$",
            "subjectDomainName": "WORKGROUP",
            "subjectUserSid": "S-1-5-18",
            "targetUserName": "Système",
            "targetDomainName": "AUTORITE NT",
            "targetUserSid": "S-1-5-18",
            "logonType": "5",
            "authenticationPackageName": "Negotiate",
            "targetLogonId": "0x3e7",
            "processName": r"C:\Windows\System32\services.exe",
            "processId": "0x450",
        },
        system={
            "providerName": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "severityValue": "AUDIT_SUCCESS",
        },
    )

    result = normalize_alert(alert)
    event = result["event"]

    assert event["event_type"] == "4624"
    assert event["family"] == "windows_event"
    assert event["event_action"] == "logon_success"
    assert event["event_outcome"] == "success"

    assert event["subject_username"] == "DESKTOP-IHHCJPP$"
    assert event["target_username"] == "Système"
    assert event["username"] == "Système"

    assert event["subject_domain"] == "WORKGROUP"
    assert event["target_domain"] == "AUTORITE NT"
    assert event["logon_type"] == "5"
    assert event["authentication_package"] == "Negotiate"
    assert event["target_logon_id"] == "0x3e7"

    assert event["provider_name"] == (
        "Microsoft-Windows-Security-Auditing"
    )
    assert event["channel"] == "Security"
    assert event["severity_value"] == "AUDIT_SUCCESS"


def test_normalize_windows_5010():
    alert = create_windows_alert(
        "5010",
        system={
            "providerName": "Netwtw10",
            "channel": "System",
            "severityValue": "ERROR",
            "level": "2",
            "message": "Intel Wi-Fi adapter returned an invalid value",
        },
    )

    event = normalize_alert(alert)["event"]

    assert event["event_type"] == "5010"
    assert event["family"] == "windows_event"
    assert event["provider_name"] == "Netwtw10"
    assert event["channel"] == "System"
    assert event["severity_value"] == "ERROR"
    assert event["event_message"] == (
        "Intel Wi-Fi adapter returned an invalid value"
    )
    assert event["event_action"] == "unknown"
    assert event["event_outcome"] == "unknown"


def test_normalize_windows_16384():
    alert = create_windows_alert(
        "16384",
        system={
            "providerName": "Microsoft-Windows-Security-SPP",
            "channel": "Application",
            "severityValue": "INFORMATION",
            "message": "Software Protection service restart scheduled successfully",
        },
    )

    event = normalize_alert(alert)["event"]

    assert event["event_type"] == "16384"
    assert event["provider_name"] == "Microsoft-Windows-Security-SPP"
    assert event["channel"] == "Application"
    assert event["severity_value"] == "INFORMATION"
    assert event["event_action"] == "unknown"
    assert event["event_outcome"] == "unknown"


def test_normalize_alert_preserves_wazuh_event_id():
    alert = create_windows_alert("4624")

    result = normalize_alert(alert)

    assert result["event_id"] == "test-4624"
    assert result["source"] == "wazuh"
    assert result["agent"]["id"] == "001"
    assert result["agent"]["name"] == "CloudSentinel-Windows"
