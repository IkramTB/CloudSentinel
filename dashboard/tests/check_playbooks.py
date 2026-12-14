"""Recette locale F4 sur schéma v7 existant. Lancer depuis dashboard avec PYTHONPATH=../backend."""
from contextlib import closing
from pathlib import Path
import json
import secrets
import sqlite3
import tempfile

from fastapi.testclient import TestClient
from app.main import create_app
from app.services import accounts, database


def seed(db, book):
    # Données synthétiques ciblées, exclusivement dans validation.db.
    if book["source"] == "wazuh":
        key = db.execute("SELECT min(id) FROM detections").fetchone()[0]
        db.execute("UPDATE detections SET rule_id=? WHERE id=?", (book["selectors"][0], key))
        return {"detection_ids": [key]}, ("UPDATE detections SET risk_score=CASE WHEN risk_score=1 THEN 2 ELSE 1 END WHERE id=?", key)
    event = secrets.token_hex(32)
    stamp = "2026-11-10T08:00:00+00:00"
    finding = []
    if book["evidence"] == "posture":
        row = db.execute("SELECT id,control FROM cloud_findings WHERE status='FAIL' AND control IN (?,?)",
                         book["selectors"]).fetchone()
        finding.append({"id": row[0], "control": row[1]})
    payload = {"signature": [book["selectors"][0]], "context": {"posture_findings": finding}}
    db.execute("""INSERT INTO cloud_events VALUES (?,(SELECT min(id) FROM cloud_runs),
                'synthetic','lab','000000000000','us-east-1',?,'lab','lab','test','success',?,?,'{}')""",
               (event, {"iam-change": "iam", "bucket-exposure": "s3", "security-group": "ec2"}[book["id"]], stamp, stamp))
    db.execute("INSERT INTO cloud_assessments VALUES (?,NULL,?,40,1,?)", (event, stamp, json.dumps(payload)))
    return {"cloud_ids": [event]}, ("UPDATE cloud_assessments SET risk_score=41 WHERE event_id=?", event)


def check(client, db, headers, book):
    name = book["id"]
    evidence, change = seed(db, book)
    db.commit()

    def post(path, body=None, code=200, actor=0):
        result = client.post("/api/"+path, headers=headers[actor], json=body)
        assert result.status_code == code, (name, path.split("/")[-1], result.status_code, code)
        return result.json()

    reason = {"reason": "Exercice synthétique"}
    for case in ("incompatible", "expired", "edited", "rejected", "success", "changed"):
        incident = post("incidents", {"title": "Recette "+name, "category": "lab", "severity": "medium",
                                      "description": case, **({} if case == "incompatible" else evidence)}, 201)["id"]
        base = "incidents/"+incident
        path = base+"/playbooks"
        proposal = {"playbook": name, **reason}
        post(path, dict(proposal, version=1), 409)
        post(base+"/transition", {"version": 1, "status": "TRIAGED", **reason})
        post(path, dict(proposal, version=1), 409)
        if case == "incompatible":
            post(path, dict(proposal, version=2), 422)
            continue
        approval = post(path, dict(proposal, version=2))["id"]
        url = "response/approvals/"+approval
        post(url+"/simulate", code=409)
        post(url+"/approve", reason, 403)
        if case == "rejected":
            post(url+"/reject", reason, actor=1)
        else:
            post(url+"/approve", reason, actor=1)
        if case == "expired":
            db.execute("UPDATE response_approvals SET expires_at='2025-01-01T00:00:00+00:00' WHERE id=?", (approval,))
        if case == "edited":
            post(base+"/notes", {"version": 2, "kind": "observation", "content": "Version suivante"})
        if case == "changed":
            db.execute(change[0], (change[1],))
        db.commit()
        if case == "success":
            simulation = post(url+"/simulate")["simulation"]
            assert simulation["external_actions"] == 0 and simulation["recommendations"] == book["steps"]
        post(url+"/simulate", code=409)
        runs = client.get("/api/response/runs", params={"incident_id": incident}, headers=headers[0]).json()["items"]
        assert len(runs) == int(case == "success")
        if runs:
            assert runs[0]["approval_id"] == approval and json.loads(runs[0]["result"]) == simulation
            history = client.get("/api/"+base+"/timeline", headers=headers[0]).json()["items"]
            assert sum(x["kind"] == "approval.simulated" for x in history) == 1
    print(name, "OK | état/version 409 | preuve absente 422 | sans accord 409 | auto 403 | expirée, modifiée, refusée, preuve altérée, rejeu 409 | simulation 200 | journal 1 | externe 0", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("Assertions requises")
    original = database.DATABASE_PATH.resolve()
    with tempfile.TemporaryDirectory(prefix="cs-books-") as folder:
        copy = Path(folder)/"validation.db"
        assert copy.resolve() != original and not copy.exists()
        with closing(sqlite3.connect(copy)) as db:
            with closing(sqlite3.connect(original.as_uri()+"?mode=ro", uri=True)) as src:
                assert src.execute("PRAGMA user_version").fetchone()[0] == 7
                src.backup(db)
            database.DATABASE_DIR = copy.parent
            database.DATABASE_PATH = copy
            assert Path(db.execute("PRAGMA database_list").fetchone()[2]).resolve() == database.DATABASE_PATH
            admin = db.execute("SELECT id FROM security_users WHERE active=1 AND role='admin'").fetchone()[0]
            headers = []
            with TestClient(create_app()) as client:
                for username in ("soc-proposer", "soc-reviewer"):
                    secret = secrets.token_hex(32)
                    accounts.create_account(username, secret, "admin", secrets.token_hex(16), admin)
                    login = client.post("/api/auth/login", json={"username": username, "password": secret})
                    assert login.status_code == 200
                    headers.append({"Authorization": "Bearer "+login.json()["access_token"]})
                books = client.get("/api/playbooks", headers=headers[0]).json()["items"]
                assert {b["id"] for b in books} == {"auth-failures", "windows-registry", "iam-change", "security-group", "bucket-exposure"}
                for book in books:
                    check(client, db, headers, book)


if __name__ == "__main__":
    main()
