"""Analyse comportementale et corrélation explicables sur les observations Cloud."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json

from app.services.cloud_store import CloudNotReady, cloud_connection, encode, serialize
from app.services.collectors.base import utc
from app.services.advanced_mitre import (
    MITRE_MAPPING_VERSION, mitre_reference, with_mitre_reference,
)
from app.services.detection_engine.anomaly_detector import RobustAnomalyDetector
from app.services.detection_engine.risk_scorer import RiskScorer


WINDOW = timedelta(minutes=5)
MAX_WINDOW_EVENTS = 1000

KUBE_AUDIT_SOURCE = "kubernetes-audit-import"

KUBE_FAILURE_SIGNATURE = (
    "CS-K8S-001",
    "Acces API Kubernetes refuse",
)

KUBE_REPEAT_SIGNATURE = (
    "CS-K8S-002",
    "Refus repetes acces API Kubernetes",
)


AUTH_FAILURE_SIGNATURE = (
    "CS-CLOUD-ACT-016",
    "Echec authentification AWS Console",
)

AUTH_REPEAT_SIGNATURE = (
    "CS-CLOUD-ACT-017",
    "Echecs repetes authentification AWS Console",
)

SIGNATURES = {
    ("s3", "PutBucketPolicy"): ("CS-CLOUD-ACT-001", "Modification de politique S3"),
    ("iam", "AttachRolePolicy"): ("CS-CLOUD-ACT-002", "Attachement de politique à un rôle IAM"),
    ("iam", "PutRolePolicy"): ("CS-CLOUD-ACT-003", "Modification de politique intégrée à un rôle IAM"),
    ("iam", "CreateUser"): ("CS-CLOUD-ACT-004", "Creation utilisateur IAM"),
    ("iam", "CreateAccessKey"): ("CS-CLOUD-ACT-005", "Creation cle acces IAM"),
    ("iam", "AttachUserPolicy"): ("CS-CLOUD-ACT-006", "Attachement politique utilisateur IAM"),
    ("iam", "PutUserPolicy"): ("CS-CLOUD-ACT-007", "Modification politique utilisateur IAM"),
    ("iam", "AddUserToGroup"): ("CS-CLOUD-ACT-008", "Ajout utilisateur a un groupe IAM"),
    ("cloudtrail", "StopLogging"): ("CS-CLOUD-ACT-012", "Arret journalisation CloudTrail"),
    ("cloudtrail", "DeleteTrail"): ("CS-CLOUD-ACT-013", "Suppression Trail CloudTrail"),
}


CONTEXTUAL_SIGNATURES = {
    ("iam", "ListUsers"): (
        "CS-CLOUD-ACT-009", "Enumeration repetee des utilisateurs IAM"),
    ("iam", "ListRoles"): (
        "CS-CLOUD-ACT-010", "Enumeration repetee des roles IAM"),
    ("s3", "GetObject"): (
        "CS-CLOUD-ACT-011", "Lectures repetees des objets S3"),
    ("ec2", "RunInstances"): (
        "CS-CLOUD-ACT-014", "Creations repetees instances EC2"),
    ("ec2", "AuthorizeSecurityGroupIngress"): (
        "CS-CLOUD-ACT-015", "Exposition reseau SSH ou RDP"),
}

CONTEXT_THRESHOLDS = {
    ("iam", "ListUsers"): 5,
    ("iam", "ListRoles"): 5,
    ("s3", "GetObject"): 10,
    ("ec2", "RunInstances"): 3,
}


def contextual_signature(connection, event, stamp):
    key = (event["service"], event["event_type"])

    aws_failure = key == ("signin", "ConsoleLogin")

    kube_failure = (
        key == ("kubernetes", "AccessForbidden")
        and event["source"] == KUBE_AUDIT_SOURCE
    )

    if (aws_failure or kube_failure) and event["outcome"] == "failure":
        if not event["principal_id"]:
            return None, None

        threshold = 5

        rows = connection.execute("""
            SELECT id FROM cloud_events
            WHERE scope=? AND principal_id=? AND source=?
              AND service=? AND event_type=?
              AND outcome='failure'
              AND event_at>=?
              AND (
                  event_at<?
                  OR (event_at=? AND id<=?)
              )
            ORDER BY event_at DESC, id DESC
            LIMIT ?
        """, (
            event["scope"],
            event["principal_id"],
            event["source"],
            *key,
            utc(stamp - WINDOW),
            event["event_at"],
            event["event_at"],
            event["id"],
            threshold,
        )).fetchall()

        if len(rows) < threshold:
            return None, None

        repeat_rule = (
            KUBE_REPEAT_SIGNATURE
            if kube_failure
            else AUTH_REPEAT_SIGNATURE
        )

        return repeat_rule, {
            "threshold": threshold,
            "matched_at_least": len(rows),
            "window_seconds": 300,
            "event_ids": [row["id"] for row in rows],
        }

    if event["outcome"] != "success":
        return None, None

    if key == ("ec2", "AuthorizeSecurityGroupIngress"):
        payload = json.loads(event["payload_json"])
        if payload.get("network_sensitive_ingress") is True:
            return CONTEXTUAL_SIGNATURES[key], {
                "event_ids": [event["id"]],
                "public_sensitive_ingress": True,
            }
        return None, None

    threshold = CONTEXT_THRESHOLDS.get(key)

    if not threshold or not event["principal_id"]:
        return None, None

    rows = connection.execute("""
        SELECT id FROM cloud_events
        WHERE scope=? AND principal_id=? AND source=?
          AND service=? AND event_type=?
          AND outcome='success'
          AND event_at>=? AND event_at<=?
        ORDER BY event_at DESC, id DESC
        LIMIT ?
    """, (
        event["scope"], event["principal_id"], event["source"],
        *key, utc(stamp - WINDOW), utc(stamp), threshold,
    )).fetchall()

    if len(rows) < threshold:
        return None, None

    return CONTEXTUAL_SIGNATURES[key], {
        "threshold": threshold,
        "matched_at_least": len(rows),
        "window_seconds": 300,
        "event_ids": [row["id"] for row in rows],
    }



class InvalidAnalysis(ValueError):
    pass


class MissingObservation(LookupError):
    pass


def now():
    return datetime.now(timezone.utc)


@contextmanager
def advanced_connection(write=False):
    with cloud_connection(write=write) as connection:
        if connection.execute("PRAGMA user_version").fetchone()[0] not in (5, 6, 7):
            raise CloudNotReady()
        yield connection


def floor_window(value):
    utc(value)
    value = value.astimezone(timezone.utc)
    return value.replace(minute=value.minute // 5 * 5, second=0, microsecond=0)


def signature(event):
    key = (event["service"], event["event_type"])

    if key == ("signin", "ConsoleLogin") and event["outcome"] == "failure":
        return AUTH_FAILURE_SIGNATURE

    if (
        key == ("kubernetes", "AccessForbidden")
        and event["outcome"] == "failure"
        and event["source"] == KUBE_AUDIT_SOURCE
    ):
        return KUBE_FAILURE_SIGNATURE

    return SIGNATURES.get(key) if event["outcome"] == "success" else None


def window_rows(connection, scope, principal, start):
    return connection.execute("""
        SELECT id, source, service, event_type, outcome, resource_id FROM cloud_events
        WHERE scope=? AND principal_id=? AND event_at>=? AND event_at<?
        ORDER BY event_at, id LIMIT ?
    """, (scope, principal, utc(start), utc(start + WINDOW), MAX_WINDOW_EVENTS + 1)).fetchall()


def features(events):
    sample = {"activity_count": len(events), "failed_count": sum(e["outcome"] == "failure" for e in events)}
    if events and all(e["resource_id"] for e in events):
        sample["distinct_resources"] = len({e["resource_id"] for e in events})
    return sample


def bind_identity(scope, principal, agent, username, actor_id):
    with advanced_connection(write=True) as connection:
        connection.execute("""
            INSERT INTO cloud_identity_bindings VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope, principal) DO UPDATE SET agent=excluded.agent,
                username=excluded.username, verified_at=excluded.verified_at, actor_id=excluded.actor_id
        """, (scope, principal, agent, username, utc(now()), actor_id))


def build_baseline(scope, principal, starts, actor_id):
    starts = sorted(starts, key=utc)
    if len(starts) != len(set(starts)) or any(
        start != floor_window(start) or start + WINDOW > now() for start in starts
    ):
        raise InvalidAnalysis("Fenêtres distinctes, closes et alignées sur cinq minutes requises.")
    if not 8 <= len(starts) <= 60:
        raise InvalidAnalysis("De huit à soixante fenêtres de référence sont requises.")
    samples, windows = [], []
    with advanced_connection(write=True) as connection:
        for start in starts:
            events = window_rows(connection, scope, principal, start)
            if not 1 <= len(events) <= MAX_WINDOW_EVENTS or any(signature(event) for event in events):
                raise InvalidAnalysis("Fenêtre vide, hors limite ou contenant une action sensible connue.")
            samples.append(features(events))
            windows.append({"start": utc(start), "event_ids": [event["id"] for event in events]})
        shared = set.intersection(*(set(sample) for sample in samples))
        detector = RobustAnomalyDetector().fit([{key: sample[key] for key in shared} for sample in samples])
        end = utc(starts[-1] + WINDOW)
        evidence = encode({"windows": windows, "statistics": detector.baseline,
                           "policy": "operator_reviewed_windows", "threshold": detector.threshold})
        connection.execute("""
            INSERT INTO cloud_baselines(scope, principal, reference_end, created_at, actor_id, evidence_json)
            VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
        """, (scope, principal, end, utc(now()), actor_id, evidence))
        baseline_id = connection.execute("""
            SELECT id FROM cloud_baselines WHERE scope=? AND principal=? AND reference_end=? AND evidence_json=?
        """, (scope, principal, end, evidence)).fetchone()[0]
        return {"id": baseline_id, "reference_end": end, "sample_count": len(windows),
                "features": sorted(shared)}


def anomaly(connection, event, stamp):
    start = floor_window(stamp)
    baseline = connection.execute("""
        SELECT * FROM cloud_baselines WHERE scope=? AND principal=? AND reference_end<=?
        ORDER BY id DESC LIMIT 1
    """, (event["scope"], event["principal_id"], utc(start))).fetchone()
    if not event["principal_id"]:
        return {"status": "missing_principal"}, None
    if start + WINDOW > now():
        return {"status": "window_open"}, None
    if baseline is None:
        return {"status": "insufficient_disjoint_baseline"}, None
    events = window_rows(connection, event["scope"], event["principal_id"], start)
    if len(events) > MAX_WINDOW_EVENTS:
        return {"status": "window_limit"}, baseline["id"]
    reference = json.loads(baseline["evidence_json"])
    detector = RobustAnomalyDetector(threshold=reference["threshold"])
    detector.baseline = reference["statistics"]
    result = detector.score(features(events))
    result["event_ids"] = [item["id"] for item in events]
    result["window_start"] = utc(start)
    return result, baseline["id"]


def wazuh_context(connection, event, stamp):
    if not event["scope"].startswith("authorized_export:"):
        return None
    binding = connection.execute("""
        SELECT * FROM cloud_identity_bindings WHERE scope=? AND principal=?
    """, (event["scope"], event["principal_id"])).fetchone()
    if binding is None:
        return None
    detection = connection.execute("""
        SELECT id, rule_id, last_seen FROM detections
        WHERE rule_id='CS-AUTH-001' AND agent_id=? AND username=?
        AND julianday(last_seen)>=julianday(?) AND julianday(last_seen)<=julianday(?)
        ORDER BY julianday(last_seen) DESC, id DESC LIMIT 1
    """, (binding["agent"], binding["username"], utc(stamp - WINDOW), utc(stamp))).fetchone()
    if detection is None:
        return None
    links = connection.execute("""
        SELECT source_event_id FROM detection_events WHERE detection_id=?
        AND julianday(event_timestamp)<=julianday(?) ORDER BY id DESC LIMIT 100
    """, (detection["id"], utc(stamp))).fetchall()
    if not links:
        return None
    return {"detection_id": detection["id"], "rule_id": detection["rule_id"],
            "verified_at": binding["verified_at"], "binding_actor_id": binding["actor_id"],
            "verification": "operator_asserted", "source_event_ids": [row[0] for row in links]}


def asset_context(connection, event):
    asset = connection.execute("""
        SELECT a.id, o.run_id, o.payload_json FROM cloud_assets a
        JOIN cloud_asset_observations o ON o.asset_id=a.id
        WHERE a.scope=? AND a.resource_id=? AND o.observed_at<=?
        ORDER BY o.observed_at DESC, o.run_id DESC LIMIT 1
    """, (event["scope"], event["resource_id"], event["event_at"])).fetchone()
    findings = connection.execute("""
        WITH ranked AS (
            SELECT id, status, severity, payload_json, row_number() OVER (
                PARTITION BY source, control ORDER BY observed_at DESC, run_id DESC, id DESC
            ) AS rank FROM cloud_findings WHERE scope=? AND resource_id=? AND observed_at<=?
        )
        SELECT id, severity FROM ranked
        WHERE rank=1 AND status='FAIL' AND json_extract(payload_json, '$.tracking_status') <> 'archived'
        ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id
        LIMIT 20
    """, (event["scope"], event["resource_id"], event["event_at"])).fetchall()
    tags = json.loads(asset["payload_json"])["tags"] if asset else {}
    configured = tags.get("criticality")
    criticality, confidence = "unknown", "unknown"
    if configured in ("low", "medium", "high", "critical"):
        criticality, confidence = configured, "declared"
    elif tags.get("environment") in ("production", "prod"):
        criticality, confidence = "high", "estimated"
    return {"asset_id": asset["id"] if asset else None, "asset_run_id": asset["run_id"] if asset else None,
            "criticality": criticality, "criticality_basis": confidence,
            "posture_findings": [dict(row) for row in findings]}


def risk(rule, behavior, correlation, context):
    detected = bool(rule or behavior.get("is_anomaly"))
    if not detected:
        return None, {}
    anomaly_score = behavior.get("anomaly_score") if behavior.get("is_anomaly") else None
    legacy = RiskScorer().score({"risk_score": 65 if rule else 45,
                                 "severity": "high" if rule else "medium"})
    criticality = RiskScorer.ASSET_CRITICALITY_BONUS[context["criticality"]]
    if context["criticality_basis"] == "estimated":
        criticality = min(criticality, 3)
    posture = 0
    if context["posture_findings"]:
        severity = context["posture_findings"][0]["severity"]
        posture = {"critical": 8, "high": 6, "medium": 4}.get(severity, 2)
    factors = {"base": legacy["risk_score"], "anomaly": round(15 * (anomaly_score or 0), 2),
               "context": max(criticality, posture), "criticality_candidate": criticality,
               "posture_candidate": posture, "correlation": 10 if correlation else 0}
    return round(min(100, sum(factors[name] for name in ("base", "anomaly", "context", "correlation"))), 2), factors


def evaluate(event_id):
    with advanced_connection(write=True) as connection:
        event = connection.execute("SELECT * FROM cloud_events WHERE id=?", (event_id,)).fetchone()
        if event is None:
            raise MissingObservation()
        stamp = datetime.fromisoformat(event["event_at"])

        rule = signature(event)
        contextual, evidence = contextual_signature(
            connection, event, stamp
        )
        if contextual in (AUTH_REPEAT_SIGNATURE, KUBE_REPEAT_SIGNATURE):
            rule = contextual
        else:
            rule = rule or contextual
        behavior, baseline = anomaly(connection, event, stamp)
        correlation = wazuh_context(connection, event, stamp) if rule else None
        context = asset_context(connection, event)
        score, factors = risk(rule, behavior, correlation, context)
        payload = {
            "formula_version": "2.0-cloud", "signature": rule,
            "mitre": mitre_reference(rule[0] if rule else None),
            "mitre_mapping_version": MITRE_MAPPING_VERSION,
            "contextual_evidence": evidence,
            "anomaly": behavior, "correlation": correlation, "context": context, "factors": factors,
            "event": {"source": event["source"], "scope": event["scope"], "event_at": event["event_at"]},
            "correlation_rule": "CS-MULTI-001" if correlation else None,
            "data_quality": {"resource_identified": event["resource_id"] is not None,
                             "principal_identified": event["principal_id"] is not None,
                             "behavior_evaluated": behavior["status"] == "evaluated"},
        }
        connection.execute("""
            INSERT INTO cloud_assessments VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET baseline_id=excluded.baseline_id,
                evaluated_at=excluded.evaluated_at, risk_score=excluded.risk_score,
                detected=excluded.detected, payload_json=excluded.payload_json
        """, (event_id, baseline, utc(now()), score, int(score is not None), encode(payload)))
        return with_mitre_reference(serialize(connection.execute(
            "SELECT * FROM cloud_assessments WHERE event_id=?", (event_id,)
        ).fetchone()))


def list_assessments(limit, offset):
    with advanced_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM cloud_assessments ORDER BY detected DESC, risk_score DESC, event_id
            LIMIT ? OFFSET ?
        """, (limit, offset))
        return [with_mitre_reference(serialize(row)) for row in rows]


def list_baselines(limit, offset):
    with advanced_connection() as connection:
        rows = connection.execute("""
            SELECT id, scope, principal, reference_end, created_at,
                   json_array_length(evidence_json, '$.windows') AS window_count
            FROM cloud_baselines ORDER BY id DESC LIMIT ? OFFSET ?
        """, (limit, offset))
        return [dict(row) for row in rows]
