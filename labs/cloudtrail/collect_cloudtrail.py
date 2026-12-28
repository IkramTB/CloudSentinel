import argparse
import getpass
import hashlib
import json
import shutil
import time

from pathlib import Path
from datetime import datetime, timezone, timedelta

import boto3

from botocore.config import Config
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "raw"

SERVICES = {
    "iam.amazonaws.com",
    "s3.amazonaws.com",
    "ec2.amazonaws.com",
    "signin.amazonaws.com",
    "cloudtrail.amazonaws.com"
}

def check_storage():
    for disk, minimum in [
        ("/mnt/c", 15),
        ("/mnt/d", 30)
    ]:
        free = shutil.disk_usage(disk).free / 1024**3

        if free <= minimum:
            raise RuntimeError(
                f"STOP stockage : {disk} {free:.3f} Gio"
            )

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--region",
        default="us-east-1"
    )

    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        choices=range(1, 169)
    )

    parser.add_argument(
        "--max-pages",
        type=int,
        default=5,
        choices=range(1, 11)
    )

    args = parser.parse_args()

    check_storage()

    access_key = getpass.getpass(
        "AWS Access Key ID : "
    )

    secret_key = getpass.getpass(
        "AWS Secret Access Key : "
    )

    session_token = getpass.getpass(
        "AWS Session Token (vide si absent) : "
    )

    if not access_key or not secret_key:
        raise RuntimeError("Identifiants AWS absents")

    session = boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        aws_session_token=session_token or None,
        region_name=args.region
    )

    del access_key
    del secret_key
    del session_token

    config = Config(
        connect_timeout=10,
        read_timeout=30,
        retries={
            "max_attempts": 2,
            "mode": "standard"
        }
    )

    sts = session.client(
        "sts",
        config=config,
        endpoint_url=(
            f"https://sts.{args.region}.amazonaws.com"
        )
    )

    sts.get_caller_identity()

    print("AUTHENTIFICATION AWS : OK")

    client = session.client(
        "cloudtrail",
        config=config,
        endpoint_url=(
            f"https://cloudtrail.{args.region}.amazonaws.com"
        )
    )

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=args.hours)

    events = {}
    token = None
    fetched = 0
    invalid = 0
    pages = 0

    for page in range(args.max_pages):
        check_storage()

        params = {
            "StartTime": start,
            "EndTime": end,
            "MaxResults": 50
        }

        if token:
            params["NextToken"] = token

        response = client.lookup_events(**params)

        pages += 1

        for item in response.get("Events", []):
            fetched += 1

            try:
                event = json.loads(
                    item["CloudTrailEvent"]
                )

                event_id = event.get("eventID")

                if not event_id:
                    invalid += 1
                    continue

                if event.get("eventSource") not in SERVICES:
                    continue

                events[event_id] = event

            except (ValueError, KeyError, TypeError):
                invalid += 1

        token = response.get("NextToken")

        print(
            f"Page {page + 1} : "
            f"{fetched} evenements recuperes"
        )

        if not token:
            break

        time.sleep(1)

    OUTPUT.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    path = OUTPUT / f"cloudtrail-{stamp}.json"

    payload = {
        "source": "aws_cloudtrail",
        "mode": "live",
        "region": args.region,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "pages": pages,
        "fetched": fetched,
        "invalid": invalid,
        "truncated": bool(token),
        "events": list(events.values())
    }

    with path.open("x", encoding="utf-8") as f:
        json.dump(
            payload,
            f,
            indent=2,
            ensure_ascii=False
        )

    digest = hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    print("===== RESULTATS =====")
    print("Evenements recuperes :", fetched)
    print("Evenements retenus :", len(events))
    print("Evenements invalides :", invalid)
    print("Collecte tronquee :", bool(token))
    print("SHA256 :", digest)
    print("Fichier :", path)

if __name__ == "__main__":
    try:
        main()
    except ClientError as exc:
        print(
            "ERREUR AWS :",
            exc.response.get("Error", {}).get("Code")
        )
        raise SystemExit(1)
