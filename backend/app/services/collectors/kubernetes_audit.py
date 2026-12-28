"""Normalisation des journaux d'audit Kubernetes du laboratoire local."""
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.services.collectors.base import Batch, utc
from app.services.collectors.normalization import Identifier


SOURCE = "kubernetes-audit-import"
CLUSTER = "cloudsentinel-k8s"
NAMESPACE = "cloudsentinel-lab"
SCOPE = f"local_cluster:{CLUSTER}:{NAMESPACE}"


class AuditUser(BaseModel):
    username: Identifier


class AuditObject(BaseModel):
    namespace: Literal["cloudsentinel-lab"]
    resource: Identifier
    name: Identifier | None = None
    apiGroup: str | None = None
    subresource: Identifier | None = None


class AuditStatus(BaseModel):
    code: int = Field(strict=True, ge=100, le=599)


class AuditRecord(BaseModel):
    apiVersion: Literal["audit.k8s.io/v1"]
    kind: Literal["Event"]
    level: Literal["Metadata"]
    stage: Literal["ResponseComplete"]
    auditID: UUID
    stageTimestamp: datetime
    verb: Identifier
    user: AuditUser
    impersonatedUser: AuditUser | None = None
    objectRef: AuditObject
    responseStatus: AuditStatus
    annotations: dict[str, str] = Field(default_factory=dict)


class KubernetesAuditImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster: Literal["cloudsentinel-k8s"]
    records: list[AuditRecord] = Field(
        min_length=1, max_length=25
    )


def kubernetes_batches(body: KubernetesAuditImport):
    batch = Batch(
        SOURCE,
        SCOPE,
        utc(datetime.now(timezone.utc)),
    )

    for item in body.records:
        actor = item.user.username

        principal = (
            item.impersonatedUser.username
            if item.impersonatedUser is not None
            else actor
        )

        code = item.responseStatus.code

        if code == 403:
            event_type = "AccessForbidden"
        else:
            event_type = (
                f"{item.verb}:{item.objectRef.resource}"
            )

        outcome = (
            "success" if 200 <= code < 300
            else "failure" if code >= 400
            else "unknown"
        )

        resource_id = (
            f"{NAMESPACE}:"
            f"{item.objectRef.apiGroup or 'core'}:"
            f"{item.objectRef.resource}:"
            f"{item.objectRef.name or '*'}"
        )

        batch.events.append({
            "schema_version": 1,
            "source_event_id": str(item.auditID),
            "event_at": utc(item.stageTimestamp),
            "account_id": CLUSTER,
            "region": "local",
            "service": "kubernetes",
            "event_type": event_type,
            "principal_id": principal,
            "resource_id": resource_id,
            "outcome": outcome,
            "provider": "kubernetes",
            "provenance": "local_cluster",
            "cluster": CLUSTER,
            "namespace": NAMESPACE,
            "verb": item.verb,
            "resource": item.objectRef.resource,
            "response_code": code,
            "actor_id": actor,
            "impersonated": item.impersonatedUser is not None,
            "authorization_decision": item.annotations.get(
                "authorization.k8s.io/decision"
            ),
        })

    return [batch]
