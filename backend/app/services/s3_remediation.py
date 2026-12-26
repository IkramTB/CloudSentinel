"""Remediation S3 strictement limitee au laboratoire Moto."""

import json
import os
from contextlib import closing

from app.services.collectors.localstack import (
    local_client,
    verify_simulator,
)

BUCKET = "cloudsentinel-lab-soar-remediation"
RESOURCE = f"arn:aws:s3:::{BUCKET}"
ACCOUNT = "000000000000"
REGION = "us-east-1"

PUBLIC_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CloudSentinelLabPublicRead",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": RESOURCE + "/*",
    }],
}

PROTECTION = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


class RemediationRefused(RuntimeError):
    pass


def validate_target(resource_id, account, region):
    if os.getenv("CLOUDSENTINEL_SOAR_MOTO") != "1":
        raise RemediationRefused(
            "Remediation effective desactivee."
        )

    if (resource_id, account, region) != (
        RESOURCE, ACCOUNT, REGION
    ):
        raise RemediationRefused(
            "Ressource hors du laboratoire autorise."
        )


def snapshot(client):
    policy = client.get_bucket_policy(Bucket=BUCKET)

    document = json.loads(policy["Policy"])

    from app.services.collectors.localstack import moto_policy_public

    public = moto_policy_public(
        client, BUCKET,
        client.get_bucket_policy_status(Bucket=BUCKET)
    )

    block = client.get_public_access_block(
        Bucket=BUCKET
    )["PublicAccessBlockConfiguration"]

    return {
        "policy": document,
        "public": public,
        "public_block": {
            key: block[key] for key in PROTECTION
        },
    }


def validate_before(before):
    if before["policy"] != PUBLIC_POLICY:
        raise RemediationRefused(
            "Politique differente du scenario autorise."
        )

    if before["public"] is not True:
        raise RemediationRefused(
            "Exposition publique non confirmee."
        )

    if all(before["public_block"].values()):
        raise RemediationRefused(
            "Blocage public deja actif."
        )


def inspect(resource_id, account, region):
    validate_target(resource_id, account, region)
    verify_simulator("moto")

    with closing(local_client("s3", REGION)) as client:
        before = snapshot(client)
        validate_before(before)
        return before


def verify_after(client):
    from botocore.exceptions import ClientError

    try:
        client.get_bucket_policy(Bucket=BUCKET)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
    else:
        raise RemediationRefused(
            "Une politique est toujours presente."
        )

    block = client.get_public_access_block(
        Bucket=BUCKET
    )["PublicAccessBlockConfiguration"]

    if any(block.get(key) is not True for key in PROTECTION):
        raise RemediationRefused(
            "Protections incompletes apres execution."
        )

    return {
        "policy": None,
        "public_block": {
            key: block[key] for key in PROTECTION
        },
        "verified": True,
    }


def execute(resource_id, account, region, expected_before):
    validate_target(resource_id, account, region)
    verify_simulator("moto")

    with closing(local_client("s3", REGION)) as client:
        before = snapshot(client)
        validate_before(before)

        if before != expected_before:
            raise RemediationRefused(
                "Configuration modifiee depuis la validation."
            )

        client.put_public_access_block(
            Bucket=BUCKET,
            PublicAccessBlockConfiguration=PROTECTION.copy(),
        )

        current = snapshot(client)

        if current["policy"] != PUBLIC_POLICY:
            raise RemediationRefused(
                "Politique modifiee pendant la remediation."
            )

        if current["public_block"] != PROTECTION:
            raise RemediationRefused(
                "Activation des protections non confirmee."
            )

        client.delete_bucket_policy(Bucket=BUCKET)

        after = verify_after(client)

        return {
            "mode": "moto",
            "resource_id": RESOURCE,
            "external_actions": 2,
            "before": before,
            "after": after,
            "verified": True,
        }
