"""Normalisation d'inventaire et contrôles de posture déterministes."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.services.collectors.base import Batch, utc
from app.services.collectors.normalization import Account, Identifier, Provenance, Region, scope


class NetworkPermission(BaseModel):
    protocol: str
    first_port: int | None = Field(default=None, ge=0, le=65535)
    last_port: int | None = Field(default=None, ge=0, le=65535)
    cidrs: list[str] = Field(default_factory=list, max_length=50)


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resource_id: Identifier
    name: Identifier
    kind: Literal["user", "group", "role", "policy", "bucket", "instance", "security_group"]
    status: Literal["active", "unknown", "pending", "running", "stopping", "stopped",
                    "shutting-down", "terminated"] = "unknown"
    tags: dict[str, str] = Field(default_factory=dict, max_length=25)
    public_policy: bool | None = None
    public_block: list[bool] | None = Field(default=None, min_length=4, max_length=4)
    encryption: str | None = Field(default=None, max_length=32)
    versioning: str | None = Field(default=None, max_length=32)
    logging_enabled: bool | None = None
    ingress: list[NetworkPermission] | None = Field(default=None, max_length=50)
    groups: list[Identifier] = Field(default_factory=list, max_length=25)


class InventoryImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provenance: Provenance
    account_id: Account
    region: Region
    service: Literal["iam", "s3", "ec2"]
    observed_at: datetime
    resources: list[Resource] = Field(max_length=25)


KINDS = {
    "iam": {"user", "group", "role", "policy"},
    "s3": {"bucket"},
    "ec2": {"instance", "security_group"},
}


def collect_inventory(
    body: InventoryImport, *, source: str = "aws-inventory-import", lab: bool = False,
) -> Batch:
    observed = utc(body.observed_at)
    provenance = "localstack" if lab else body.provenance
    batch = Batch(source, scope(provenance, body.account_id, body.region), observed)
    ids = set()
    for item in body.resources:
        if item.kind not in KINDS[body.service] or item.resource_id in ids:
            raise ValueError("Ressource incompatible ou dupliquée.")
        ids.add(item.resource_id)
        tags = {}
        for key in ("environment", "criticality"):
            value = item.tags.get(key, "").lower()
            if value in {"low", "medium", "high", "critical", "production", "test", "development"}:
                tags[key] = value
        evidence = {
            "public_policy": item.public_policy, "public_block": item.public_block,
            "encryption": item.encryption if item.encryption in ("AES256", "aws:kms", "aws:kms:dsse") else None,
            "versioning": item.versioning if item.versioning in ("Enabled", "Suspended") else None,
            "logging_enabled": item.logging_enabled,
            "groups": item.groups,
        }
        common = {
            "provider": "aws", "provenance": provenance,
            "resource_id": item.resource_id, "account_id": body.account_id,
            "region": body.region, "service": body.service, "observed_at": observed,
        }
        batch.assets.append({
            **common, "kind": item.kind, "name": item.name, "status": item.status,
            "tags": tags, "metadata": evidence,
        })
        if item.kind == "bucket":
            checks = [
                ("CS-CSPM-S3-01", "Politique S3 classée publique", item.public_policy, "high",
                 "Réviser les principaux de la politique et les blocages effectifs du compte."),
                ("CS-CSPM-S3-02", "Blocage public du bucket incomplet",
                 None if item.public_block is None else not all(item.public_block), "medium",
                 "Vérifier les quatre options et les protections au niveau du compte."),
            ]
        elif item.kind == "security_group":
            checks = [
                (control, title, allows_internet(item.ingress, port), "high",
                 "Restreindre la source réseau et vérifier le chemin d'accès effectif.")
                for control, title, port in (
                    ("CS-CSPM-EC2-01", "Entrée SSH Internet autorisée par le groupe", 22),
                    ("CS-CSPM-EC2-02", "Entrée RDP Internet autorisée par le groupe", 3389),
                )
            ]
        else:
            checks = []

        for control, title, failed, severity, remedy in checks:
            batch.findings.append({
                **common, "source_uid": control, "control": control, "title": title,
                "status": "UNKNOWN" if failed is None else ("FAIL" if failed else "PASS"),
                "severity": severity, "remediation": remedy, "tracking_status": "open",
            })
    return batch


def allows_internet(ingress: list[NetworkPermission] | None, port: int) -> bool | None:
    if ingress is None:
        return None
    for rule in ingress:
        if not {"0.0.0.0/0", "::/0"}.intersection(rule.cidrs):
            continue
        if rule.protocol == "-1" or (
            rule.protocol in ("tcp", "6") and rule.first_port is not None
            and rule.last_port is not None and rule.first_port <= port <= rule.last_port
        ):
            return True
    return False
