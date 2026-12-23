"""Dossiers de la campagne F6 historique, exclusivement sur copie privée."""
from contextlib import closing
import sqlite3
from app.api.incidents import Create, Transition
from app.services import incidents, database
from app.services.playbooks import CATALOG
from check_playbooks import seed


def prepare(copy):
    if copy != database.DATABASE_PATH or copy.name != "validation.db" or not copy.parent.name.startswith("cs-ui-"):
        raise RuntimeError("Base de recette exigée")
    with closing(sqlite3.connect(copy)) as db:
        analyst = {"id": db.execute("SELECT id FROM security_users WHERE username='soc-analyst'").fetchone()[0],
                   "role": "analyst"}
        for name, book in CATALOG.items():
            if name not in {"auth-failures","windows-registry","security-group","bucket-exposure","iam-change"}:
                continue
            if name == "windows-registry":
                links = {"detection_ids": [db.execute("SELECT id FROM detections WHERE rule_id='CS-FIM-001' LIMIT 1").fetchone()[0]]}
            else:
                links, _ = seed(db, book.model_dump(mode="json"))
            db.commit()
            data = Create(title="Exercice "+name, severity="medium", category="laboratoire",
                          description="Preuves synthétiques pour la validation des réponses", **links)
            identifier = incidents.create(analyst, "lab", data)["id"]
            incidents.change(identifier, analyst, "lab", "transition",
                             Transition(version=1, status="TRIAGED", reason="Revue de laboratoire"))
