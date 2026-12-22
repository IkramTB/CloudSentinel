"""Normalisation d'inventaire et contrôles de posture déterministes."""

from datetime import datetime
from ipaddress import ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.services.collectors.base import Batch, utc, identity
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
    kind: Literal["user", "group", "role", "policy", "bucket", "instance", "security_group", "volume"]
    mfa: bool | None = None
    old_key: bool | None = None
    unrestricted: bool | None = None
    encrypted: bool | None = None
    public_ip: bool | None = None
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
    "ec2": {"instance", "security_group", "volume"},
}


def collect_inventory(
    body: InventoryImport, *, source: str = "aws-inventory-import", lab: bool = False,
) -> Batch:
    observed = utc(body.observed_at)
    provenance = source if lab else body.provenance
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
            "mfa": item.mfa, "old_key": item.old_key, "unrestricted": item.unrestricted,
            "encrypted": item.encrypted, "public_ip": item.public_ip,
            "public_policy": item.public_policy, "public_block": item.public_block,
            "encryption": item.encryption if item.encryption in ("AES256", "aws:kms", "aws:kms:dsse") else None,
            "versioning": item.versioning if item.versioning in ("Enabled", "Suspended", "Disabled") else None,
            "ingress_digest": identity(*(sorted(r.model_dump_json() for r in item.ingress))) if item.ingress is not None else None,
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

        if lab or item.kind != "bucket" or item.model_fields_set & {"encryption", "versioning", "logging_enabled"}:
            checks.extend(extra_checks(item))
        for control, title, failed, severity, remedy in checks:
            batch.findings.append({
                **common, "source_uid": control, "control": control, "title": title,
                "status": "UNKNOWN" if failed is None else ("FAIL" if failed else "PASS"),
                "severity": severity, "remediation": remedy, "tracking_status": "open",
            })
    return batch


def extra_checks(item):
    def missing(value):
        return None if value is None else not value

    if item.kind == "user":
        return [
            ("CS-CSPM-IAM-01", "Utilisateur sans MFA", missing(item.mfa), "high",
             "Vérifier la présence d’un accès console et activer le MFA."),
            ("CS-CSPM-IAM-02", "Clé active de plus de 90 jours", item.old_key, "high",
             "Préparer une rotation contrôlée et privilégier des rôles temporaires.")]
    if item.kind == "policy":
        return [("CS-CSPM-IAM-03", "Politique locale autorisant toutes les actions", item.unrestricted,
                 "critical", "Restreindre les actions et les ressources puis vérifier les rattachements.")]
    if item.kind == "bucket":
        return [
            ("CS-CSPM-S3-03", "Chiffrement par défaut", False if item.encryption in
             ("AES256", "aws:kms", "aws:kms:dsse") else None, "high",
             "Vérifier le chiffrement par défaut et la politique des clés."),
            ("CS-CSPM-S3-04", "Versionnement inactif", None if item.versioning not in ("Enabled","Disabled","Suspended") else
             item.versioning != "Enabled", "medium", "Évaluer le versionnement et le cycle de vie."),
            ("CS-CSPM-S3-05", "Journalisation S3 inactive", missing(item.logging_enabled), "medium",
             "Prévoir une destination de journaux protégée.")]
    if item.kind == "volume":
        return [("CS-CSPM-EC2-03", "Volume EBS non chiffré", missing(item.encrypted), "high",
                 "Planifier la migration vers un volume chiffré après sauvegarde vérifiée.")]
    if item.kind == "instance":
        return [("CS-CSPM-EC2-04", "Adresse IPv4 publique", item.public_ip, "medium",
                 "Confirmer le besoin d’une IP publique et contrôler les routes et les ACL.")]
    return []


def allows_internet(ingress: list[NetworkPermission] | None, port: int) -> bool | None:
    if ingress is None:
        return None
    unknown = False
    for rule in ingress:
        internet = False
        for cidr in rule.cidrs:
            try:
                if ip_network(cidr, strict=False).prefixlen == 0:
                    internet = True
            except ValueError:
                unknown = True
        if not internet:
            continue
        if rule.protocol in ("tcp", "6") and (rule.first_port is None or rule.last_port is None
                                               or rule.first_port > rule.last_port):
            unknown = True
        if rule.protocol == "-1" or (
            rule.protocol in ("tcp", "6") and rule.first_port is not None
            and rule.last_port is not None and rule.first_port <= port <= rule.last_port
        ):
            return True
    return None if unknown else False
