"""Démonstration éphémère en boucle locale. Aucune migration, aucun compte principal copié."""
import getpass
import secrets
import socket
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

import uvicorn
from fastapi.responses import JSONResponse
from app.main import create_app
from app.services import accounts, database, incidents, incident_response
from app.services.detection_engine.rule_engine import RuleEngine
from app.services.detection_engine.risk_scorer import RiskScorer
from app.api.incidents import Create, Transition, Proposal, Note


def schema(copy, import_moto=True):
    original = database.DATABASE_PATH.resolve()
    if copy.exists() or original == copy.resolve():
        raise RuntimeError("Emplacement de démonstration invalide")
    with closing(sqlite3.connect(original.as_uri()+"?mode=ro", uri=True)) as src, closing(sqlite3.connect(copy)) as db:
        src.execute("BEGIN")
        if src.execute("pragma user_version").fetchone()[0] != 7:
            raise RuntimeError("Schéma v7 requis")
        for sql, in src.execute("""SELECT sql FROM sqlite_master WHERE type IN ('table','index')
                AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY type DESC"""):
            db.execute(sql)
        db.execute("PRAGMA user_version=7")
        for table in ("cloud_runs", "cloud_assets", "cloud_asset_observations", "cloud_findings"):
            if not import_moto:
                continue
            condition = "source='moto'" if table != "cloud_asset_observations" else (
                "run_id IN (SELECT id FROM cloud_runs WHERE source='moto') AND "
                "asset_id IN (SELECT id FROM cloud_assets WHERE source='moto')")
            for row in src.execute(f"SELECT * FROM {table} WHERE {condition}"):
                db.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in row)})", row)
        db.commit()
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Inventaire de démonstration incohérent")
    database.DATABASE_PATH = copy
    database.DATABASE_DIR = copy.parent


def seed(passwords):
    admin = accounts.create_account("demo-admin", passwords[0], "admin", "demo", bootstrap=True)
    analyst = accounts.create_account("demo-analyst", passwords[1], "analyst", "demo", admin["id"])
    accounts.create_account("demo-observer", passwords[2], "observer", "demo", admin["id"])
    event = {"agent": {"id": "001", "name": "Windows-Lab"}, "event": {"event_type": "registry_fim",
             "family": "fim", "rule_id": "751", "event_action": "deleted", "username": "demo"}}
    item = RuleEngine().evaluate_event(event)[0]
    stamp = datetime.now(timezone.utc).isoformat()
    detection = database.save_detection({**item, "risk_score": RiskScorer().score(item)["risk_score"],
        "fingerprint": "synthetic-demo", "first_seen": stamp, "last_seen": stamp},
        source_event_ids=["synthetic-demo"])["detection_id"]
    for label in ("Simulation consignée", "Approbation en attente"):
        case = incidents.create(analyst, "demo", Create(title="Exercice synthétique · "+label,
            category="FIM", description="Démonstration locale", severity="medium", detection_ids=[detection]))["id"]
        incidents.change(case, analyst, "demo", "transition", Transition(version=1, status="TRIAGED", reason="Revue"))
        incidents.change(case, analyst, "demo", "notes", Note(version=2, kind="observation", content="Revue de laboratoire"))
        approval = incident_response.propose(case, analyst, "demo", Proposal(version=3, playbook="windows-registry",
                                              reason="Exercice de séparation des rôles"))["id"]
        if label.startswith("Simulation"):
            incident_response.decision(approval, admin, "demo", "APPROVED", "Contrôle distinct")
            incident_response.decision(approval, analyst, "demo", "SIMULATED")
    return analyst


def main():
    check = "--check" in sys.argv
    if not check:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 18181))
    with tempfile.TemporaryDirectory(prefix="cloudsentinel-demo-") as tmp:
        copy = Path(tmp)/"lab.db"
        audit_lab = "--cspm" in sys.argv
        schema(copy, import_moto=not audit_lab)
        passwords = []
        for role in ("admin", "analyst", "observer"):
            value = secrets.token_hex(24) if check else getpass.getpass("Secret temporaire distinct pour demo-"+role+" (12 à 128 caractères) ")
            if not 12 <= len(value) <= 128 or value in passwords:
                raise SystemExit("Longueur invalide ou valeur réutilisée")
            passwords.append(value)
        if audit_lab:
            from validate_cspm import exercise
            admin = accounts.create_account("demo-admin", passwords[0], "admin", "demo", bootstrap=True)
            analyst = accounts.create_account("demo-analyst", passwords[1], "analyst", "demo", admin["id"])
            accounts.create_account("demo-observer", passwords[2], "observer", "demo", admin["id"])
            print(exercise(admin), flush=True)
        else:
            analyst = seed(passwords)
        if "--soar" in sys.argv:
            from validate_soar import replay
            print(replay(analyst), flush=True)
        if "--ti" in sys.argv:
            from validate_ti import replay
            print(replay(), flush=True)
        if "--ml" in sys.argv:
            from validate_ml import replay
            from app.services.detection_engine import behavior_ml as ml
            archive = Path(__file__).resolve().parents[2] / "reports/validation_technique_20261220_0014/sauvegarde/wazuh-partiel.tar.gz"
            if ml.path().parent != copy.parent:
                raise RuntimeError("Base ML non isolée")
            ml.save(replay(archive))
        app = create_app()

        @app.middleware("http")
        async def limit_lab(request, call_next):
            path = request.url.path
            if path == "/demo-health":
                return JSONResponse({"mode": "cloudsentinel-ephemeral-v7"})
            if (path in ("/api/detections/advanced/ml", "/api/soar/review") or path.startswith(("/api/intelligence","/api/cloud/audits"))) and request.method != "GET":
                return JSONResponse({"detail": "Rejeu en lecture seule"}, status_code=403)
            if path.startswith(("/api/detections/run", "/api/alerts", "/api/wazuh", "/api/cloud/collect/")):
                return JSONResponse({"detail": "Opération exclue de la démonstration"}, status_code=403)
            return await call_next(request)

        if check:
            from fastapi.testclient import TestClient
            with TestClient(app) as client:
                for role, password in zip(("admin", "analyst", "observer"), passwords):
                    response = client.post("/api/auth/login", json={"username": "demo-"+role, "password": password})
                    if response.status_code != 200:
                        raise RuntimeError("Authentification non validée")
                    headers = {"Authorization": "Bearer "+response.json()["access_token"]}
                    if "--ml" in sys.argv and role != "observer":
                        result = client.get("/api/detections/advanced/ml", headers=headers)
                        if not result.json()["run"]["windows"]:
                            raise RuntimeError("Rejeu indisponible")
                    if client.get("/api/dashboard/overview", headers=headers).status_code != 200:
                        raise RuntimeError("Vue SOC indisponible")
            with closing(sqlite3.connect(copy)) as db:
                for table in ("security_users", "detections", "cloud_assets", "cloud_findings", "incidents", "response_approvals", "playbook_runs"):
                    print(table, db.execute("SELECT count(*) FROM "+table).fetchone()[0])
                if db.execute("PRAGMA foreign_key_check").fetchone():
                    raise RuntimeError("Liens invalides")
        else:
            passwords.clear()
            uvicorn.run(app, host="127.0.0.1", port=18181, access_log=False)


if __name__ == "__main__":
    main()
