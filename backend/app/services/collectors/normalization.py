"""Projection minimale des formats CloudTrail et Prowler ASFF."""

from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.services.collectors.base import Batch, utc


Identifier = Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")]
Account = Annotated[str, StringConstraints(pattern=r"^[0-9]{12}$")]
Region = Annotated[str, StringConstraints(pattern=r"^(global|[a-z]{2}(-[a-z0-9]+)+-[0-9]+)$", max_length=32)]
AwsRegion = Region
Provenance = Literal["synthetic", "authorized_export"]


class Principal(BaseModel):
    arn: Identifier | None = None
    principalId: Identifier | None = None


class CloudTrailResource(BaseModel):
    ARN: Identifier | None = None


class CloudTrailRecord(BaseModel):
    requestParameters: dict | None = None
    eventID: Identifier
    eventTime: datetime
    eventSource: Identifier
    eventName: Identifier
    recipientAccountId: Account
    awsRegion: Region
    userIdentity: Principal
    errorCode: Identifier | None = None
    resources: list[CloudTrailResource] = Field(default_factory=list, max_length=25)


class CloudTrailImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provenance: Provenance
    records: list[CloudTrailRecord] = Field(min_length=1, max_length=25)


class AsffResource(BaseModel):
    Id: Identifier
    Type: Identifier
    Region: AwsRegion | None = None


class AsffCompliance(BaseModel):
    Status: Literal["PASSED", "FAILED", "WARNING", "NOT_AVAILABLE"]
    RelatedRequirements: list[Identifier] = Field(default_factory=list, max_length=16)


class AsffSeverity(BaseModel):
    Label: Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class RemediationAdvice(BaseModel):
    Text: Annotated[str, StringConstraints(max_length=1024)] = ""


class AsffRemediation(BaseModel):
    Recommendation: RemediationAdvice | None = None


class AsffRecord(BaseModel):
    Id: Identifier
    GeneratorId: Identifier
    ProductArn: Identifier
    AwsAccountId: Account
    Region: AwsRegion | None = None
    UpdatedAt: datetime
    Compliance: AsffCompliance
    Severity: AsffSeverity
    Resources: list[AsffResource] = Field(min_length=1, max_length=10)
    Title: Annotated[str, StringConstraints(max_length=256)]
    Description: Annotated[str, StringConstraints(max_length=1024)] = ""
    Remediation: AsffRemediation | None = None
    RecordState: Literal["ACTIVE", "ARCHIVED"] = "ACTIVE"


class AsffImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provenance: Provenance
    findings: list[AsffRecord] = Field(min_length=1, max_length=25)


def scope(provenance: str, account: str, region: str) -> str:
    return f"{provenance}:{account}:{region}"



def sensitive_ingress(params):
    if not isinstance(params, dict):
        return False

    def items(value):
        if isinstance(value, dict):
            value = value.get("items", [])
        return value if isinstance(value, list) else []

    permissions = items(params.get("ipPermissions"))

    if "ipProtocol" in params:
        permissions = permissions + [params]

    for rule in permissions:
        if not isinstance(rule, dict):
            continue

        protocol = str(rule.get("ipProtocol", "")).lower()
        start = rule.get("fromPort")
        end = rule.get("toPort")

        sensitive = protocol == "-1" or (
            protocol in ("tcp", "6")
            and type(start) is int
            and type(end) is int
            and any(start <= port <= end for port in (22, 3389))
        )

        if not sensitive:
            continue

        ranges = (
            items(rule.get("ipRanges"))
            + items(rule.get("ipv6Ranges"))
            + [rule]
        )

        for entry in ranges:
            if isinstance(entry, dict) and (
                entry.get("cidrIp") == "0.0.0.0/0"
                or entry.get("cidrIpv6") == "::/0"
            ):
                return True

    return False


def cloudtrail_batches(body: CloudTrailImport) -> list[Batch]:
    now = utc(datetime.now(timezone.utc))
    batches = {}
    for item in body.records:
        event_at = utc(item.eventTime)
        key = scope(body.provenance, item.recipientAccountId, item.awsRegion)
        batch = batches.setdefault(key, Batch("cloudtrail-import", key, now))
        assets = sorted({asset.ARN for asset in item.resources if asset.ARN})
        batch.events.append({
            "schema_version": 1, "source_event_id": item.eventID, "event_at": event_at,
            "account_id": item.recipientAccountId, "region": item.awsRegion,
            "service": item.eventSource.removesuffix(".amazonaws.com"), "event_type": item.eventName,
            "principal_id": item.userIdentity.arn or item.userIdentity.principalId,
            "resource_id": assets[0] if len(assets) == 1 else None,
            "outcome": "failure" if item.errorCode else "success",
            "provider": "aws", "provenance": body.provenance,
        })

        if (
            item.eventSource == "ec2.amazonaws.com"
            and item.eventName == "AuthorizeSecurityGroupIngress"
            and not item.errorCode
            and sensitive_ingress(item.requestParameters)
        ):
            batch.events[-1]["network_sensitive_ingress"] = True

    return list(batches.values())


def prowler_batches(body: AsffImport) -> list[Batch]:
    now = utc(datetime.now(timezone.utc))
    statuses = {"PASSED": "PASS", "FAILED": "FAIL", "WARNING": "UNKNOWN", "NOT_AVAILABLE": "UNKNOWN"}
    batches = {}
    for item in body.findings:
        arn = item.ProductArn.split(":", 5)
        if len(arn) != 6 or arn[:3] != ["arn", "aws", "securityhub"] or not (
            arn[5].lower() == "product/prowler/prowler"
        ):
            raise ValueError("Produit ASFF Prowler attendu.")
        observed = utc(item.UpdatedAt)
        for resource in item.Resources:
            region = resource.Region or item.Region
            if not region:
                raise ValueError("Région ASFF absente.")
            key = scope(body.provenance, item.AwsAccountId, region)
            batch = batches.setdefault(key, Batch("prowler-asff-import", key, now))
            recommendation = item.Remediation.Recommendation if item.Remediation else None
            parts = resource.Id.split(":", 5)
            batch.findings.append({
                "source_uid": item.Id, "account_id": item.AwsAccountId, "region": region,
                "resource_id": resource.Id, "service": parts[2] if resource.Id.startswith("arn:") and len(parts) == 6 else resource.Type,
                "observed_at": observed, "control": item.GeneratorId,
                "status": statuses[item.Compliance.Status], "severity": item.Severity.Label.lower(),
                "title": item.Title, "description": item.Description,
                "remediation": recommendation.Text if recommendation else "",
                "frameworks": item.Compliance.RelatedRequirements,
                "tracking_status": "archived" if item.RecordState == "ARCHIVED" else "open",
                "provider": "aws", "provenance": body.provenance,
            })
    return list(batches.values())
