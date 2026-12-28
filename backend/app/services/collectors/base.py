"""Contrats d'observation, sans dépendance à un fournisseur distant."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Protocol


def utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Un horodatage avec fuseau est requis.")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def identity(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Source:
    id: str
    kind: str
    capabilities: tuple[str, ...]
    provenance: str


SOURCES = {
    s.id: s for s in (
        Source("wazuh", "telemetry", ("alerts",), "existing_wazuh_pipeline"),
        Source("localstack", "inventory", ("iam", "s3", "ec2"), "loopback_lab"),
        Source("moto", "inventory", ("iam", "s3", "ec2"), "loopback_moto"),
        Source("aws-inventory-import", "inventory", ("iam", "s3", "ec2"), "aws_service_format"),
        Source("cloudtrail-import", "telemetry", ("cloudtrail",), "aws_cloudtrail_format"),
        Source("kubernetes-audit-import", "telemetry", ("audit",), "local_kubernetes_cluster"),
        Source("prowler-asff-import", "posture", ("json-asff",), "prowler_export"),
    )
}


@dataclass
class Batch:
    source: str
    scope: str
    observed_at: str
    assets: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class InventoryCollector(Protocol):
    def collect(self, *, account: str, region: str, service: str, limit: int) -> Batch: ...
