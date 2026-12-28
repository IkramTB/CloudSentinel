import json
import shutil

from pathlib import Path
from datetime import datetime, timezone, timedelta
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
ACCOUNT = "000000000000"
REGION = "us-east-1"

for disk, minimum in [("/mnt/c", 15), ("/mnt/d", 30)]:
    assert shutil.disk_usage(disk).free / 1024**3 > minimum

now = datetime.now(timezone.utc)
records = []

def add_event(
    service,
    action,
    seconds,
    parameters=None,
    response=None,
    error=None
):
    event = {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "SYNTHETIC-LAB-USER",
            "accountId": ACCOUNT,
            "userName": "cloudsentinel-lab",
            "arn": (
                f"arn:aws:iam::{ACCOUNT}:"
                "user/cloudsentinel-lab"
            )
        },
        "eventTime": (
            now + timedelta(seconds=seconds)
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": service,
        "eventName": action,
        "awsRegion": REGION,
        "sourceIPAddress": "192.0.2.10",
        "userAgent": "CloudSentinel-Synthetic-Lab",
        "requestParameters": parameters,
        "responseElements": response,
        "requestID": str(uuid4()),
        "eventID": str(uuid4()),
        "readOnly": False,
        "managementEvent": True,
        "eventCategory": "Management",
        "eventType": (
            "AwsConsoleSignIn"
            if action == "ConsoleLogin"
            else "AwsApiCall"
        ),
        "recipientAccountId": ACCOUNT
    }

    if error:
        event["errorCode"] = error

    records.append(event)

# Cinq echecs de connexion
for i in range(5):
    add_event(
        "signin.amazonaws.com",
        "ConsoleLogin",
        -120 + i * 10,
        response={"ConsoleLogin": "Failure"},
        error="FailedAuthentication"
    )

# Creation d'une cle IAM
add_event(
    "iam.amazonaws.com",
    "CreateAccessKey",
    -60,
    parameters={
        "userName": "cloudsentinel-lab"
    }
)

# Attribution de privileges administrateur
add_event(
    "iam.amazonaws.com",
    "AttachUserPolicy",
    -50,
    parameters={
        "userName": "cloudsentinel-lab",
        "policyArn": (
            "arn:aws:iam::aws:policy/"
            "AdministratorAccess"
        )
    }
)

# Modification des permissions S3
add_event(
    "s3.amazonaws.com",
    "PutBucketPolicy",
    -40,
    parameters={
        "bucketName": "cloudsentinel-lab-bucket",
        "bucketPolicy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": (
                    "arn:aws:s3:::"
                    "cloudsentinel-lab-bucket/*"
                )
            }]
        }
    }
)

# Ouverture dangereuse d'un port SSH
add_event(
    "ec2.amazonaws.com",
    "AuthorizeSecurityGroupIngress",
    -30,
    parameters={
        "groupId": "sg-synthetic-lab",
        "ipPermissions": {
            "items": [{
                "ipProtocol": "tcp",
                "fromPort": 22,
                "toPort": 22,
                "ipRanges": {
                    "items": [{
                        "cidrIp": "0.0.0.0/0"
                    }]
                }
            }]
        }
    }
)

# Desactivation de la journalisation
add_event(
    "cloudtrail.amazonaws.com",
    "StopLogging",
    -20,
    parameters={
        "name": "synthetic-lab-trail"
    }
)

# Evenement normal : controle des faux positifs
add_event(
    "signin.amazonaws.com",
    "ConsoleLogin",
    -10,
    response={"ConsoleLogin": "Success"}
)

stamp = now.strftime("%Y%m%d_%H%M%S_%f")

path = ROOT / f"synthetic-cloudtrail-{stamp}.json"

with path.open("x", encoding="utf-8") as f:
    json.dump(
        {"Records": records},
        f,
        indent=2
    )

print("MODE : SYNTHETIQUE")
print("Aucun appel AWS effectue")
print("Nombre d'evenements :", len(records))
print("Fichier :", path)
