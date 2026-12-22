"""Bounded, opt-in audit of the loopback Moto lab. No AWS write operations."""
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import replace
import json
import logging
import sqlite3
import time
from uuid import uuid4

from fastapi import HTTPException

from app.services import accounts, cloud_store, database, incidents
from app.services.collectors.base import identity
from app.services.collectors.localstack import LocalStackCollector
from app.services.playbooks import CATALOG

LOG = logging.getLogger(__name__)
REGION = "us-east-1"
ACCOUNT = "000000000000"
SERVICES = ("iam", "s3", "ec2")
CRITICAL = {"CS-CSPM-EC2-01", "CS-CSPM-EC2-02", "CS-CSPM-S3-01", "CS-CSPM-IAM-03"}
KEEP = 60


@contextmanager
def exclusive():
    # A separate SQLite writer lock releases on process exit, including abnormal stops.
    with closing(sqlite3.connect(database.DATABASE_PATH.with_suffix(".cspm.sqlite3"), timeout=0)) as guard:
        try:
            guard.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError:
            raise HTTPException(409, "Une collecte est déjà en cours.") from None
        try:
            yield
        finally:
            guard.rollback()


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS cspm_plan(
        id INTEGER PRIMARY KEY CHECK(id=1), minutes INTEGER, due INTEGER, actor INTEGER, failure TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS cspm_history(
        slot INTEGER PRIMARY KEY, seq INTEGER UNIQUE, payload TEXT NOT NULL)""")


def plan(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='cspm_plan'").fetchone():
        return db.execute("SELECT * FROM cspm_plan WHERE id=1").fetchone()


def status():
    with incidents.connection() as db:
        p = plan(db)
        history = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='cspm_history'").fetchone():
            history = [json.loads(r[0]) for r in db.execute("SELECT payload FROM cspm_history ORDER BY seq DESC")]
        return dict(minutes=p["minutes"] if p else 0, due=p["due"] if p else None,
                    failure=p["failure"] if p else None, history=history)


def configure(user, rid, minutes):
    with exclusive(), incidents.connection(True) as db:
        setup(db)
        due = int(time.time()) + 60*minutes if minutes else None
        db.execute("INSERT OR REPLACE INTO cspm_plan VALUES(1,?,?,?,NULL)", (minutes, due, user["id"]))
        accounts.audit_row(db, "cspm.schedule", 200, rid, user["id"])
    return {"minutes": minutes, "due": due}


def collect():
    collector = LocalStackCollector(simulator="moto")
    batches, errors = [], {}
    for service in SERVICES:
        try:
            batch = collector.collect(account=ACCOUNT, region=REGION, service=service, limit=10)
        except Exception:
            errors[service] = ["collector_unavailable"]
            continue
        batches.append(batch)
        if batch.errors:
            errors[service] = sorted(set(batch.errors))
    return batches, errors


def open_case(db, user, rid, item, scope, finding_id):
    from app.api.incidents import Create
    book = next(b.id for b in CATALOG.values() if b.evidence == "posture" and item["control"] in b.selectors)
    body = Create(title="CSPM · Moto · " + item["title"], severity="critical", category="CSPM",
                  description=f"Simulation AWS · {item['control']} · {item['resource_id']} · FAIL. "
                              f"{item['remediation']} Playbook proposé : {book}. Aucune modification exécutée.")
    ident = incidents.create(user, rid, body, transaction=db)["id"]
    incidents.log(db, ident, user, rid, "cspm.created",
                  dict(control=item["control"], resource_id=item["resource_id"], scope=scope,
                       finding_id=finding_id, book=book))
    return ident


def persist(db, user, rid, batches, errors, mode):
    setup(db)
    counts = Counter()
    critical = []
    changes = new = assets = 0
    for batch in batches:
        keep = []
        prior = {}
        for item in batch.findings:
            counts[item["status"]] += 1
            key = (batch.scope, item["resource_id"], item["control"])
            last = db.execute("""SELECT id,status FROM cloud_findings
                WHERE source='moto' AND scope=? AND resource_id=? AND control=?
                ORDER BY observed_at DESC,run_id DESC LIMIT 1""", key).fetchone()
            if last is None or last["status"] != item["status"]:
                keep.append(item)
                changes += int(last is not None)
            if item["status"] != "FAIL":
                continue
            known = db.execute("""SELECT status FROM cloud_findings
                WHERE source='moto' AND scope=? AND resource_id=? AND control=? AND status IN ('FAIL','PASS')
                ORDER BY observed_at DESC,run_id DESC LIMIT 1""", key).fetchone()
            fresh = not known or known[0] == "PASS"
            new += int(fresh)
            if item["control"] in CRITICAL:
                fid = (last["id"] if last and last["status"] == "FAIL" else
                       identity(batch.source, batch.scope, item["source_uid"], item["resource_id"], item["observed_at"]))
                prior[fid] = (item, fresh)
        modified = []
        for asset in batch.assets:
            record = db.execute("SELECT payload_json FROM cloud_assets WHERE id=?",
                (identity(batch.source, batch.scope, asset["resource_id"]),)).fetchone()
            if not record or json.loads(record[0]) != {k:v for k,v in asset.items() if k != "observed_at"}:
                modified.append(asset)
        if modified or keep:
            delta = replace(batch, assets=modified, findings=keep)
            assets += cloud_store.store_batches([delta], db=db)[0]["asset_changes"]
        for fid, (item, fresh) in prior.items():
            incident = open_case(db, user, rid, item, batch.scope, fid) if fresh else None
            critical.append(dict(control=item["control"], resource=item["resource_id"],
                                 remedy=item["remediation"], incident=incident))
    evaluated = counts["PASS"] + counts["FAIL"]
    outcome = "error" if not batches or (errors and not counts and len(errors)==3) else "partial" if errors else "ok"
    summary = dict(at=int(time.time()), mode=mode, status=outcome, errors=errors,
                   passed=counts["PASS"], failed=counts["FAIL"], unknown=counts["UNKNOWN"],
                   score=round(100*counts["PASS"]/evaluated, 2) if evaluated else None,
                   critical=critical, new=new, changes=changes, assets=assets, request=rid)
    seq = db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM cspm_history").fetchone()[0]
    db.execute("INSERT OR REPLACE INTO cspm_history VALUES(?,?,?)", (seq % KEEP, seq, json.dumps(summary)))
    return summary


def execute(user=None, rid=None):
    scheduled = user is None
    rid = rid or uuid4().hex
    with exclusive():
        with incidents.connection() as db:
            if scheduled:
                p = plan(db)
                if not p or not p["due"] or p["due"] > time.time():
                    return
                user = {"id":p["actor"], "role":"admin"}
        accounts.audit("cspm.started", 202, rid, user["id"])
        code = 500
        try:
            if not authorized(user):
                code = 403
                raise HTTPException(403, "Autorisation expirée.")
            batches, errors = collect()
            with incidents.connection(True) as db:
                if not allowed(db, user):
                    code = 403
                    raise HTTPException(403, "Autorisation expirée.")
                result = persist(db, user, rid, batches, errors, "periodic" if scheduled else "manual")
                code = {"ok":200,"partial":206,"error":502}[result["status"]]
            return result
        finally:
            if scheduled:
                with incidents.connection(True) as db:
                    if code == 403:
                        db.execute("UPDATE cspm_plan SET minutes=0,due=NULL,failure='permission'")
                    else:
                        db.execute("UPDATE cspm_plan SET due=?+60*minutes,failure=?",
                                   (int(time.time()), "collector" if code >= 500 else None))
            accounts.audit("cspm.finished", code, rid, user["id"], best_effort=True)


def allowed(db, user):
    return db.execute("SELECT 1 FROM security_users WHERE id=? AND active=1 AND role='admin'",
                      (user["id"],)).fetchone() is not None


def authorized(user):
    with incidents.connection() as db:
        return allowed(db, user)


def tick():
    with database.get_connection() as db:
        p = plan(db)
    if p and p["due"] and p["due"] <= time.time():
        return execute()


def worker(stop):
    while not stop.wait(15):
        try:
            tick()
        except HTTPException as exc:
            if exc.status_code != 409:
                LOG.warning("Plan CSPM interrompu, vérifier les permissions.")
        except Exception:
            LOG.error("Audit CSPM indisponible, vérifier le journal.")
