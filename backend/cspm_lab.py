"""Scénario CSPM sur Moto local, puis recette HTTP avec saisie masquée."""
from collections import Counter
from contextlib import closing
import getpass
import json
import sys
import warnings

import httpx

from app.services.collectors.localstack import LocalStackCollector, local_client, verify_simulator

REGION = "us-east-1"
ACCOUNT = "000000000000"
SERVICES = ("iam", "s3", "ec2")
PREFIX = "cloudsentinel-lab-"
READS = ("cloud/sources", "cloud/assets", "cloud/findings", "cloud/posture/summary",
         "cloud/collectors/status", "dashboard/posture", "dashboard/posture/groups",
         "dashboard/overview")


def seed():
    from botocore.exceptions import ReadTimeoutError
    verify_simulator("moto")
    for service, operation in (("iam", "list_users"), ("s3", "list_buckets"), ("ec2", "describe_regions")):
        with closing(local_client(service, REGION)) as client:
            for attempt in range(6):
                try:
                    getattr(client, operation)()
                    break
                except ReadTimeoutError:
                    if attempt == 5:
                        raise
    with closing(local_client("iam", REGION)) as iam:
        user = PREFIX + "reader"
        if user not in [u["UserName"] for u in iam.list_users()["Users"]]:
            iam.create_user(UserName=user)
        name = PREFIX + "list"
        if name not in [p["PolicyName"] for p in iam.list_policies(Scope="Local")["Policies"]]:
            iam.create_policy(PolicyName=name, PolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket",
                                                       "Resource": "arn:aws:s3:::" + PREFIX + "safe"}]}))
    with closing(local_client("s3", REGION)) as s3:
        existing = {b["Name"] for b in s3.list_buckets()["Buckets"]}
        for suffix, block in (("safe", True), ("open", False)):
            bucket = PREFIX + suffix
            if bucket not in existing:
                s3.create_bucket(Bucket=bucket)
            s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(
                BlockPublicAcls=block, IgnorePublicAcls=block, BlockPublicPolicy=block,
                RestrictPublicBuckets=block))
            s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
            if block:
                s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            else:
                s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
                    "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*",
                    "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    with closing(local_client("ec2", REGION)) as ec2:
        groups = {g["GroupName"]: g for g in ec2.describe_security_groups()["SecurityGroups"]}
        for suffix, cidr in (("restricted", "192.0.2.0/24"), ("wide", "0.0.0.0/0")):
            name = PREFIX + suffix
            group = groups.get(name) or ec2.create_security_group(GroupName=name, Description="Moto CSPM lab")
            for port in (22, 3389):
                if not any(p.get("FromPort") == port and p.get("IpProtocol") == "tcp"
                           and any(r["CidrIp"] == cidr for r in p.get("IpRanges", []))
                           for p in group.get("IpPermissions", [])):
                    ec2.authorize_security_group_ingress(GroupId=group["GroupId"], IpProtocol="tcp",
                                                        FromPort=port, ToPort=port, CidrIp=cidr)
            if suffix == "restricted" and not ec2.describe_instances(
                    Filters=[{"Name": "tag:Name", "Values": [PREFIX + "vm"]}])["Reservations"]:
                ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1,
                                  SecurityGroupIds=[group["GroupId"]], TagSpecifications=[
                                      {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": PREFIX + "vm"}]}])


def preview():
    collector = LocalStackCollector(simulator="moto")
    for service in SERVICES:
        batch = collector.collect(account=ACCOUNT, region=REGION, service=service, limit=10)
        print(service, Counter(a["kind"] for a in batch.assets), batch.errors,
              Counter((f["control"], f["status"]) for f in batch.findings), flush=True)
        if batch.errors or not batch.assets:
            raise RuntimeError("Collecte incomplète")


def collect(api):
    for service in SERVICES:
        response = api.post("cloud/collect/moto", json=dict(account_id=ACCOUNT, region=REGION,
                                                            service=service, limit=10))
        print(service, response.status_code, flush=True)
        response.raise_for_status()
        run = response.json()["runs"][0]
        print(run["status"], run["asset_changes"], run["findings_added"])
        if run["status"] != "ok":
            raise RuntimeError("Collecte incomplète")
    for path in READS:
        response = api.get(path)
        print(path, response.status_code)
        response.raise_for_status()
        if path == "dashboard/posture":
            print(response.json()["counts"])
        if path == "dashboard/overview":
            print(response.json()["cloud"])


def live():
    if not sys.stdin.isatty():
        sys.exit("Terminal interactif requis")
    warnings.simplefilter("error", getpass.GetPassWarning)
    with httpx.Client(base_url="http://127.0.0.1:8001/api/", trust_env=False, timeout=60) as api:
        if api.get("http://127.0.0.1:8001/openapi.json").json()["info"]["title"] != "CloudSentinel API":
            sys.exit("API inattendue")
        result = api.post("auth/login", json={"username": getpass.getpass("Compte : "),
                                              "password": getpass.getpass("Mot de passe : ")})
        print("login", result.status_code)
        result.raise_for_status()
        api.headers["Authorization"] = "Bearer " + result.json()["access_token"]
        try:
            collect(api)
        finally:
            print("logout", api.post("auth/logout").status_code)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["seed"]:
            seed()
            preview()
        elif sys.argv[1:] == ["collect"]:
            live()
        else:
            sys.exit("Choisir seed ou collect")
    except Exception as exc:
        sys.exit("Échec CSPM : " + type(exc).__name__)
