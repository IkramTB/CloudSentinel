"""Recette FastAPI isolée avec Moto réel déjà initialisé sur la boucle locale."""
from pathlib import Path
import secrets
import sqlite3
import tempfile

from fastapi.testclient import TestClient

from app.main import create_app
from app.services import accounts, database
from app.services.cloud_schema import migrate_cloud_schema
from app.services.advanced_schema import migrate_advanced_schema
from app.services.incident_schema import migrate
from cspm_lab import collect


def main():
    with tempfile.TemporaryDirectory() as tmp:
        database.DATABASE_DIR = Path(tmp)
        database.DATABASE_PATH = Path(tmp) / "lab.db"
        with TestClient(create_app(), base_url="http://testserver/api/") as api:
            for migration in (migrate_cloud_schema, migrate_advanced_schema, migrate):
                migration(database.DATABASE_PATH)
            password = secrets.token_urlsafe(32)
            accounts.create_account("lab-cspm", password, "admin", "lab", bootstrap=True)
            assert api.get("cloud/assets").status_code == 401
            login = api.post("auth/login", json={"username": "lab-cspm", "password": password})
            assert login.status_code == 200
            api.headers["Authorization"] = "Bearer " + login.json()["access_token"]
            for cycle in (1, 2):
                collect(api)
                assets = api.get("cloud/assets").json()["items"]
                assert len(assets) == 9 and all(a["source"] == "moto" for a in assets)
                assert api.get("cloud/posture/summary").json()["counts"] == {
                    "PASS": 10, "FAIL": 9, "UNKNOWN": 2}
                runs = api.get("cloud/collectors/status").json()["runs"]
                if cycle == 2:
                    assert all(r["counts"]["asset_changes"] == 0 for r in runs[:3])
            assert api.post("auth/logout").status_code == 204
            assert api.get("cloud/assets").status_code == 401
        with sqlite3.connect(database.DATABASE_PATH) as db:
            for query in (
                "SELECT service,kind,count(*) FROM cloud_assets GROUP BY service,kind",
                "SELECT status,severity,count(*) FROM cloud_findings GROUP BY status,severity",
                "SELECT event,status,count(*) FROM security_audit WHERE event LIKE 'cloud.moto.%' GROUP BY event,status",
                "PRAGMA integrity_check",
            ):
                print(db.execute(query).fetchall())


if __name__ == "__main__":
    main()
