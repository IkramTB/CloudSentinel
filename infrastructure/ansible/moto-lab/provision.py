"""Provisionnement reproductible du laboratoire Moto local."""

import json
import sys
import shutil
from pathlib import Path
from contextlib import closing

from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.collectors.localstack import (
    local_client, verify_simulator
)

SERVICE, MODE = sys.argv[1:]

assert SERVICE in ("iam", "s3", "ec2")
assert MODE in ("plan", "apply")

PLAN = MODE == "plan"

PREFIX = "cloudsentinel-iac-"
REGION = "us-east-1"
ENDPOINT = "http://127.0.0.1:4566"

MARKER = {
    "Key": "ManagedBy",
    "Value": "CloudSentinel-Ansible"
}

changes = []
resources = {}


def tags(name):
    return [
        {"Key": "Name", "Value": PREFIX + name},
        MARKER
    ]


def require_managed(items):
    assert MARKER in items, "Ressource non geree : arret"


def one(items):
    assert len(items) <= 1, "Ressources ambigues"
    return items[0] if items else None


def filters(name):
    return [
        {"Name": "tag:Name", "Values": [PREFIX + name]}
    ]


def create(name):
    changes.append(name)
    return not PLAN


def iam(c):
    name = PREFIX + "reader"

    try:
        user = c.get_user(UserName=name)["User"]
    except c.exceptions.NoSuchEntityException:
        if create(name):
            user = c.create_user(
                UserName=name,
                Tags=[MARKER]
            )["User"]
        else:
            return

    require_managed(
        c.list_user_tags(UserName=name)["Tags"]
    )

    assert not c.list_access_keys(
        UserName=name
    )["AccessKeyMetadata"]

    assert not c.list_attached_user_policies(
        UserName=name
    )["AttachedPolicies"]

    assert not c.list_user_policies(
        UserName=name
    )["PolicyNames"]

    assert not c.list_groups_for_user(
        UserName=name
    )["Groups"]

    resources["user"] = user["Arn"]


def s3(c):
    bucket = PREFIX + "bucket"

    protection = dict(
        BlockPublicAcls=True,
        IgnorePublicAcls=True,
        BlockPublicPolicy=True,
        RestrictPublicBuckets=True
    )

    existing = {
        b["Name"]
        for b in c.list_buckets()["Buckets"]
    }

    if bucket not in existing:
        if not create(bucket):
            return

        c.create_bucket(Bucket=bucket)

        c.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=protection
        )

        c.put_bucket_tagging(
            Bucket=bucket,
            Tagging={"TagSet": [MARKER]}
        )

        c.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }]
            }
        )

        c.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={"Status": "Enabled"}
        )

    require_managed(
        c.get_bucket_tagging(Bucket=bucket)["TagSet"]
    )

    actual = c.get_public_access_block(
        Bucket=bucket
    )["PublicAccessBlockConfiguration"]

    assert actual == protection

    assert c.get_bucket_versioning(
        Bucket=bucket
    ).get("Status") == "Enabled"

    rules = c.get_bucket_encryption(
        Bucket=bucket
    )["ServerSideEncryptionConfiguration"]["Rules"]

    assert rules[0][
        "ApplyServerSideEncryptionByDefault"
    ]["SSEAlgorithm"] == "AES256"

    try:
        c.get_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "NoSuchBucketPolicy"
    else:
        raise RuntimeError("Politique S3 inattendue")

    resources["bucket"] = bucket
    resources["public_access_blocked"] = True
    resources["encryption"] = "AES256"
    resources["versioning"] = "Enabled"


def ec2(c):
    vpc = one(c.describe_vpcs(
        Filters=filters("vpc")
    )["Vpcs"])

    if vpc is None:
        if not create("vpc"):
            changes.extend([
                "subnet", "security-group", "vm-01", "vm-02"
            ])
            return

        vpc = c.create_vpc(
            CidrBlock="10.77.0.0/16",
            TagSpecifications=[{
                "ResourceType": "vpc",
                "Tags": tags("vpc")
            }]
        )["Vpc"]

    require_managed(vpc.get("Tags", []))
    assert vpc["CidrBlock"] == "10.77.0.0/16"

    vpc_id = vpc["VpcId"]
    resources["vpc"] = vpc_id

    subnet = one(c.describe_subnets(
        Filters=filters("subnet")
    )["Subnets"])

    if subnet is None:
        if not create("subnet"):
            return

        subnet = c.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.77.1.0/24",
            TagSpecifications=[{
                "ResourceType": "subnet",
                "Tags": tags("subnet")
            }]
        )["Subnet"]

    require_managed(subnet.get("Tags", []))

    assert subnet["VpcId"] == vpc_id
    assert subnet["CidrBlock"] == "10.77.1.0/24"
    assert not subnet.get("MapPublicIpOnLaunch")

    resources["subnet"] = subnet["SubnetId"]

    groups = c.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {
                "Name": "group-name",
                "Values": [PREFIX + "sg"]
            }
        ]
    )["SecurityGroups"]

    group = one(groups)

    if group is None:
        if not create("security-group"):
            return

        result = c.create_security_group(
            GroupName=PREFIX + "sg",
            Description="CloudSentinel IaC private lab",
            VpcId=vpc_id,
            TagSpecifications=[{
                "ResourceType": "security-group",
                "Tags": tags("sg")
            }]
        )

        group = c.describe_security_groups(
            GroupIds=[result["GroupId"]]
        )["SecurityGroups"][0]

    require_managed(group.get("Tags", []))
    assert not group["IpPermissions"]

    resources["security_group"] = group["GroupId"]
    resources["instances"] = []

    for name in ("vm-01", "vm-02"):
        reservations = c.describe_instances(
            Filters=filters(name) + [{
                "Name": "instance-state-name",
                "Values": [
                    "pending", "running",
                    "stopping", "stopped"
                ]
            }]
        )["Reservations"]

        instance = one([
            item
            for reservation in reservations
            for item in reservation["Instances"]
        ])

        if instance is None:
            if not create(name):
                continue

            instance = c.run_instances(
                ImageId="ami-12345678",
                InstanceType="t2.micro",
                MinCount=1,
                MaxCount=1,
                SubnetId=subnet["SubnetId"],
                SecurityGroupIds=[group["GroupId"]],
                TagSpecifications=[{
                    "ResourceType": "instance",
                    "Tags": tags(name)
                }]
            )["Instances"][0]

        require_managed(instance.get("Tags", []))

        assert instance["VpcId"] == vpc_id
        assert instance["SubnetId"] == subnet["SubnetId"]
        assert instance["InstanceType"] == "t2.micro"
        assert not instance.get("PublicIpAddress")

        assert {
            g["GroupId"]
            for g in instance["SecurityGroups"]
        } == {group["GroupId"]}

        resources["instances"].append(
            instance["InstanceId"]
        )


for disk, minimum in [("/mnt/c", 15), ("/mnt/d", 30)]:
    assert shutil.disk_usage(disk).free / 1024**3 > minimum

verify_simulator("moto")

with closing(local_client(
    SERVICE, REGION, read_timeout=60
)) as client:

    assert client.meta.endpoint_url == ENDPOINT

    {
        "iam": iam,
        "s3": s3,
        "ec2": ec2
    }[SERVICE](client)

print(json.dumps({
    "service": SERVICE,
    "mode": MODE,
    "endpoint": ENDPOINT,
    "changed": bool(changes),
    "changes": changes,
    "resources": resources
}))
