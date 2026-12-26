"""Collecte de lecture du seul émulateur loopback. SDK optionnel."""

from contextlib import closing
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
import httpx

from app.services.collectors.inventory import InventoryImport, collect_inventory


ENDPOINT = "http://127.0.0.1:4566"


class CollectorUnavailable(RuntimeError):
    """Collecteur non disponible ou réponse illisible."""


def require_loopback(request, **kwargs):
    try:
        url = urlsplit(request.url)
        safe = (url.scheme == "http" and url.hostname == "127.0.0.1" and url.port == 4566
                and url.username is None and url.password is None)
    except (ValueError, TypeError):
        safe = False
    if not safe:
        raise CollectorUnavailable("Destination du simulateur refusée.")


def local_client(service, region, *, read_timeout=4):
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise CollectorUnavailable("SDK boto3 indisponible.") from None
    client = boto3.session.Session(
        aws_access_key_id="test", aws_secret_access_key="test", region_name=region,
    ).client(
        service, region_name=region, endpoint_url=ENDPOINT,
        config=Config(
            connect_timeout=2, read_timeout=read_timeout, retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True, proxies={},
            s3={"addressing_style": "path"},
        ),
    )
    client.meta.events.register("before-send.*.*", require_loopback)
    return client


def verify_simulator(simulator):
    paths = {"moto": "/moto-api/", "localstack": "/_localstack/health"}
    try:
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=2) as client:
            response = client.get(ENDPOINT + paths[simulator])
            if response.status_code != 200:
                raise CollectorUnavailable("Identification du simulateur impossible.")
            if simulator == "moto":
                recognized = "Moto" in response.text and "text/html" in response.headers.get("content-type", "")
            else:
                recognized = isinstance(response.json().get("services"), dict)
            if not recognized:
                raise CollectorUnavailable("Le simulateur ne correspond pas à la route.")
    except (httpx.HTTPError, ValueError, AttributeError):
        raise CollectorUnavailable("Identification du simulateur impossible.") from None


def broad_allow(document):
    statements = document.get("Statement") if isinstance(document, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return None
    uncertain = False
    for entry in statements:
        if not isinstance(entry, dict) or entry.get("Effect") not in ("Allow", "Deny"):
            uncertain = True
            continue
        if entry["Effect"] == "Deny":
            continue
        if not all(entry.get(k) and isinstance(entry[k], (str, list)) for k in ("Action", "Resource")):
            uncertain = True
            continue
        if all(entry[k] == "*" or isinstance(entry[k], list) and "*" in entry[k]
               for k in ("Action", "Resource")):
            if not entry.get("Condition"):
                return True
            uncertain = True
    return None if uncertain else False


def aged_key(payload):
    if "AccessKeyMetadata" not in payload or payload.get("IsTruncated"):
        return None
    for key in payload["AccessKeyMetadata"]:
        if key.get("Status") == "Inactive":
            continue
        date = key.get("CreateDate")
        if key.get("Status") != "Active" or not isinstance(date, datetime) or not date.tzinfo:
            return None
        if datetime.now(timezone.utc) - date > timedelta(days=90):
            return True
    return False


class LocalStackCollector:
    def __init__(self, client_factory=local_client, *, simulator="localstack"):
        if simulator not in ("localstack", "moto"):
            raise ValueError("Simulateur inconnu.")
        self.client_factory = client_factory
        self.simulator = simulator

    def collect(self, *, account: str, region: str, service: str, limit: int):
        if account != "000000000000" or service not in {"iam", "ec2", "s3"} or not 1 <= limit <= 10:
            raise ValueError("Périmètre émulateur invalide.")
        if self.client_factory is local_client:
            verify_simulator(self.simulator)
        errors = []
        resources = []
        with closing(self.client_factory(service, region)) as client:
            if service == "iam":
                for plural in ("users", "groups", "roles", "policies"):
                    params = {"MaxItems": limit}
                    if plural == "policies":
                        params["Scope"] = "Local"
                    payload = self.read(client, f"list_{plural}", errors, **params)
                    if payload.get("IsTruncated") or len(payload.get(plural.capitalize(), [])) > limit:
                        errors.append("iam_snapshot_truncated")
                    kind = plural[:-1] if plural != "policies" else "policy"
                    for record in payload.get(plural.capitalize(), [])[:limit]:
                        item = {"resource_id": record["Arn"], "kind": kind,
                                "name": record[kind.capitalize() + "Name"]}
                        if kind == "user":
                            mfa = self.read(client, "list_mfa_devices", errors, UserName=item["name"])
                            if "MFADevices" in mfa and not mfa.get("IsTruncated"):
                                item["mfa"] = bool(mfa["MFADevices"])
                            keys = self.read(client, "list_access_keys", errors, UserName=item["name"])
                            item["old_key"] = aged_key(keys)
                        if kind == "policy" and record.get("DefaultVersionId"):
                            policy = self.read(client, "get_policy_version", errors, PolicyArn=record["Arn"],
                                               VersionId=record["DefaultVersionId"])
                            item["unrestricted"] = broad_allow(policy.get("PolicyVersion", {}).get("Document"))
                        resources.append(item)
            elif service == "s3":
                payload = self.read(client, "list_buckets", errors, MaxBuckets=limit)
                if payload.get("ContinuationToken") or len(payload.get("Buckets", [])) > limit:
                    errors.append("s3_snapshot_truncated")
                for record in payload.get("Buckets", [])[:limit]:
                    bucket = record["Name"]
                    public = self.read(client, "get_bucket_policy_status", errors, Bucket=bucket)
                    block = self.read(client, "get_public_access_block", errors, Bucket=bucket)
                    encryption = self.read(client, "get_bucket_encryption", errors, Bucket=bucket)
                    version = self.read(client, "get_bucket_versioning", errors, Bucket=bucket)
                    logging = self.read(client, "get_bucket_logging", errors, Bucket=bucket)
                    flags = block.get("PublicAccessBlockConfiguration", {})
                    needed = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
                    rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                    algorithm = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") if rules else None
                    resources.append({
                        "resource_id": "arn:aws:s3:::" + bucket, "name": bucket, "kind": "bucket",
                        "public_policy": (
                            moto_policy_public(client, bucket, public)
                            if self.simulator == "moto"
                            else public.get("PolicyStatus", {}).get("IsPublic")
                        ),
                        "public_block": [flags[k] for k in needed] if all(k in flags for k in needed) else None,
                        "encryption": algorithm, "versioning": version.get("Status", "Disabled") if version else None,
                        "logging_enabled": ("LoggingEnabled" in logging) if logging else None,
                    })
            else:
                groups = self.read(client, "describe_security_groups", errors, MaxResults=max(5, limit))
                instances = self.read(client, "describe_instances", errors, MaxResults=max(5, limit))
                volumes = self.read(client, "describe_volumes", errors, MaxResults=max(5, limit))
                if (any(page.get("NextToken") for page in (groups, instances, volumes))
                        or len(groups.get("SecurityGroups", [])) > limit or len(volumes.get("Volumes", [])) > limit):
                    errors.append("ec2_snapshot_truncated")
                for group in groups.get("SecurityGroups", [])[:limit]:
                    permissions = group.get("IpPermissions", [])
                    if len(permissions) > 50:
                        errors.append("ec2_ingress_truncated")
                    ingress = [
                        {"protocol": rule["IpProtocol"],
                         "first_port": rule.get("FromPort") if rule["IpProtocol"] in ("tcp", "6") else None,
                         "last_port": rule.get("ToPort") if rule["IpProtocol"] in ("tcp", "6") else None,
                         "cidrs": [value["CidrIp"] for value in rule.get("IpRanges", [])]
                            + [value["CidrIpv6"] for value in rule.get("Ipv6Ranges", [])]}
                        for rule in permissions[:50]
                    ]
                    resources.append({
                        "resource_id": f"arn:aws:ec2:{region}:{account}:security-group/{group['GroupId']}",
                        "name": group["GroupName"], "kind": "security_group",
                        "ingress": ingress if "IpPermissions" in group and len(permissions) <= 50 else None,
                    })
                flat = [item for reservation in instances.get("Reservations", [])
                        for item in reservation.get("Instances", [])]
                if len(flat) > limit:
                    errors.append("ec2_snapshot_truncated")
                for item in flat[:limit]:
                    public = item.get("PublicIpAddress") or any(
                        nic.get("Association", {}).get("PublicIp") for nic in item.get("NetworkInterfaces", []))
                    resources.append({
                        "resource_id": f"arn:aws:ec2:{region}:{account}:instance/{item['InstanceId']}",
                        "name": item["InstanceId"], "kind": "instance",
                        "public_ip": True if public else False if item.get("NetworkInterfaces") else None,
                        "status": item.get("State", {}).get("Name", "unknown"),
                        "groups": [group["GroupId"] for group in item.get("SecurityGroups", [])],
                    })
                for volume in volumes.get("Volumes", [])[:limit]:
                    name = volume["VolumeId"]
                    resources.append({"resource_id": f"arn:aws:ec2:{region}:{account}:volume/{name}",
                                      "name": name, "kind": "volume", "encrypted": volume.get("Encrypted")})
        body = InventoryImport.model_validate({
            "provenance": "synthetic", "service": service, "account_id": account,
            "region": region, "observed_at": datetime.now(timezone.utc), "resources": resources[:25],
        })
        if len(resources) > 25:
            errors.append("inventory_snapshot_truncated")
        batch = collect_inventory(body, source=self.simulator, lab=True)
        batch.errors.extend(dict.fromkeys(errors))
        return batch

    @staticmethod
    def read(client, operation, errors, **kwargs):
        try:
            return getattr(client, operation)(**kwargs)
        except CollectorUnavailable:
            raise
        except Exception:
            # Aucun message SDK ni donnée arbitraire dans les résultats ou journaux.
            errors.append(f"{operation}_unavailable")
            return {}


def moto_policy_public(client, bucket, status):
    import json
    from botocore.exceptions import ClientError

    public = status.get("PolicyStatus", {}).get("IsPublic")

    if isinstance(public, bool):
        return public

    if not bucket.startswith("cloudsentinel-lab-"):
        return None

    try:
        response = client.get_bucket_policy(Bucket=bucket)
        policy = json.loads(response["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return False
        return None
    except (ValueError, KeyError, TypeError):
        return None

    if not isinstance(policy, dict):
        return None

    expected = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*"
    }

    statements = policy.get("Statement", [])

    if isinstance(statements, list):
        for statement in statements:
            if isinstance(statement, dict):
                rule = {
                    k: v for k, v in statement.items()
                    if k != "Sid"
                }
                if rule == expected:
                    return True

    return None
