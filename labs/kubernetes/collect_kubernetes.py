import getpass
import json
import shutil
import sqlite3
import time

from pathlib import Path
from datetime import datetime
from contextlib import closing

import httpx

from app.services.collectors.kubernetes_audit import AuditRecord

ROOT = Path(__file__).resolve().parents[2]

DB = ROOT / "database/cloudsentinel.db"
PRIVATE = ROOT / "labs/kubernetes/private"
REPORTS = ROOT / "reports/validation-kubernetes"

BASE = "http://127.0.0.1:8001"
SOURCE = "kubernetes-audit-import"
SCOPE = "local_cluster:cloudsentinel-k8s:cloudsentinel-lab"

KNOWN_IDS = {
    "8a56c113-ee85-4ec9-9e0c-dfb60090baae",
    "5cf8c4f7-69bc-4b5e-83a2-bfcbbcdcfa1e",
    "d4276df6-a609-4c90-942f-eb579597f537",
    "4d5f267a-2bba-4b0d-9988-ad784df48afd",
    "72882c9e-573b-4081-8e71-10a3e50babc0",
}


def check_storage():
    for disk, minimum in [("/mnt/c", 15), ("/mnt/d", 30)]:
        free = shutil.disk_usage(disk).free / 1024**3
        print(f"{disk}: {free:.3f} Gio")

        assert free > minimum, (
            "STOP : stockage insuffisant"
        )


def connect():
    conn = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True,
    )
    conn.row_factory = sqlite3.Row
    return conn


def state():
    with closing(connect()) as conn:

        assert conn.execute(
            "PRAGMA quick_check"
        ).fetchone()[0] == "ok"

        return {
            "checkpoint": [
                tuple(row)
                for row in conn.execute(
                    "SELECT * FROM ingestion_checkpoint"
                )
            ],
            "detections": conn.execute(
                "SELECT COUNT(*) FROM detections"
            ).fetchone()[0],
        }


check_storage()

files = sorted(PRIVATE.glob("audit-*.jsonl"))

assert files, "Aucun journal Kubernetes"

raw_file = files[-1]

assert raw_file.stat().st_size <= 6_000_000

raw = [
    json.loads(line)
    for line in raw_file.read_text(
        encoding="utf-8"
    ).splitlines()
    if line.strip()
]

print("Journal utilise :", raw_file.name)
print("Evenements bruts :", len(raw))

records = {}

for row in raw:

    if (
        row.get("stage") != "ResponseComplete"
        or row.get("level") != "Metadata"
        or row.get("objectRef", {}).get("namespace")
            != "cloudsentinel-lab"
    ):
        continue

    if not isinstance(
        row.get("responseStatus", {}).get("code"),
        int,
    ):
        continue

    item = AuditRecord.model_validate(row)

    projected = item.model_dump(mode="json")

    projected["annotations"] = {
        key: value
        for key, value in projected["annotations"].items()
        if key == "authorization.k8s.io/decision"
    }

    key = str(item.auditID)

    if key in records:
        assert records[key] == projected

    records[key] = projected

assert KNOWN_IDS.issubset(records)

assert 1 <= len(records) <= 1000

print("Evenements normalisables :", len(records))
print("Refus RBAC confirmes : 5/5")

before = state()

stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

backup = ROOT / "reports/sauvegardes_manuelles" / (
    f"avant_import_kubernetes_{stamp}.db"
)

assert not backup.exists()

with closing(connect()) as src:
    with closing(sqlite3.connect(backup)) as dst:
        src.backup(dst)

        assert dst.execute(
            "PRAGMA quick_check"
        ).fetchone()[0] == "ok"

print("SAUVEGARDE :", backup)

password = getpass.getpass("Mot de passe admin2 : ")

with httpx.Client(
    base_url=BASE,
    timeout=60,
    trust_env=False,
) as client:

    response = client.post(
        "/api/auth/login",
        json={
            "username": "admin2",
            "password": password,
        },
    )

    del password

    assert response.status_code == 200

    token = (
        response.json().get("access_token")
        or response.json().get("token")
    )

    assert isinstance(token, str) and token

    client.headers["Authorization"] = f"Bearer {token}"

    try:

        catalog = client.get(
            "/api/detections/advanced/catalog"
        )

        assert catalog.status_code == 200

        ids = [
            item["id"]
            for item in catalog.json()["signatures"]
        ]

        assert len(ids) == 19
        assert {"CS-K8S-001", "CS-K8S-002"}.issubset(ids)

        print("CATALOGUE : 19/19")

        values = list(records.values())

        totals = []

        for cycle in [1, 2]:

            total = 0

            for i in range(0, len(values), 25):

                response = client.post(
                    "/api/cloud/imports/kubernetes",
                    json={
                        "cluster": "cloudsentinel-k8s",
                        "records": values[i:i+25],
                    },
                )

                assert response.status_code == 200, (
                    f"Import refuse : {response.status_code}"
                )

                total += sum(
                    run["events_added"]
                    for run in response.json()["runs"]
                )

            totals.append(total)

            print(
                f"IMPORT {cycle} :",
                total,
                "nouveaux evenements",
            )

        assert totals[1] == 0

        with closing(connect()) as conn:

            items = [
                dict(row)
                for row in conn.execute("""
                    SELECT id, event_at, outcome, event_type,
                           payload_json
                    FROM cloud_events
                    WHERE source=? AND scope=?
                    ORDER BY event_at, id
                """, (SOURCE, SCOPE))
            ]

        items_by_source_id = {
            json.loads(
                item["payload_json"]
            )["source_event_id"]: item
            for item in items
        }

        assert set(records).issubset(items_by_source_id)

        selected = sorted(
            [
                items_by_source_id[key]
                for key in KNOWN_IDS
            ],
            key=lambda row: (row["event_at"], row["id"]),
        )

        normal = next(
            (
                row for row in items
                if row["event_type"] == "create:deployments"
                and row["outcome"] == "success"
                and json.loads(
                    row["payload_json"]
                )["source_event_id"] in records
            ),
            None,
        )

        assert normal is not None, (
            "Evenement de creation Deployment introuvable"
        )

        selected.append(normal)

        proof = []

        for index, item in enumerate(selected, 1):

            check_storage()

            for attempt in range(3):

                response = client.post(
                    "/api/detections/advanced/evaluate",
                    json={"event_id": item["id"]},
                )

                if response.status_code != 429:
                    break

                try:
                    delay = int(
                        response.headers.get("Retry-After", "60")
                    )
                except ValueError:
                    delay = 60

                time.sleep(min(65, max(15, delay + 1)))

            assert response.status_code == 200, (
                f"Evaluation refusee : {response.status_code}"
            )

            result = response.json()
            payload = result["payload"]

            signature = payload.get("signature")

            rule = signature[0] if signature else None

            proof.append({
                "event_id": item["id"],
                "event_type": item["event_type"],
                "outcome": item["outcome"],
                "rule_id": rule,
                "risk_score": result["risk_score"],
                "detected": result["detected"],
                "contextual_evidence": payload.get(
                    "contextual_evidence"
                ),
            })

            print(f"{index}/6", json.dumps(proof[-1]))

            if index < len(selected):
                time.sleep(15)

    finally:
        logout = client.post("/api/auth/logout")
        print("LOGOUT :", logout.status_code)

assert [row["rule_id"] for row in proof] == [
    "CS-K8S-001",
    "CS-K8S-001",
    "CS-K8S-001",
    "CS-K8S-001",
    "CS-K8S-002",
    None,
]

assert sum(row["detected"] for row in proof) == 5

correlation = proof[4]["contextual_evidence"]

assert correlation["threshold"] == 5
assert correlation["window_seconds"] == 300
assert len(correlation["event_ids"]) == 5

with closing(connect()) as conn:

    for row in proof:
        saved = conn.execute("""
            SELECT detected, risk_score
            FROM cloud_assessments
            WHERE event_id=?
        """, (row["event_id"],)).fetchone()

        assert saved is not None
        assert saved["detected"] == row["detected"]
        assert saved["risk_score"] == row["risk_score"]

after = state()

assert before == after, (
    "Etat Wazuh modifie pendant la validation"
)

report = {
    "source": SOURCE,
    "scope": SCOPE,
    "provenance": "local_cluster",
    "raw_events": len(raw),
    "normalized_events": len(records),
    "first_import_added": totals[0],
    "replay_added": totals[1],
    "evaluated": len(proof),
    "detected": 5,
    "catalog_rules": 19,
    "sqlite_integrity": "ok",
    "wazuh_state_unchanged": True,
    "assessments": proof,
}

output = REPORTS / f"integration-kubernetes-{stamp}.json"

with output.open("x", encoding="utf-8") as f:
    json.dump(report, f, indent=2, ensure_ascii=False)

print("\n===== VALIDATION FINALE KUBERNETES =====")
print("EVENEMENTS IMPORTES :", len(records))
print("REJEU SANS DOUBLONS : OK")
print("REGLES KUBERNETES : 2/2")
print("DETECTIONS : 5/5")
print("ACTIVITE NORMALE : NON DETECTEE")
print("PERSISTANCE SQLITE : OK")
print("CHECKPOINT WAZUH INCHANGE : OK")
print("PREUVE :", output)

check_storage()

