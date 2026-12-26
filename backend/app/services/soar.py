"""Explainable triage. No response connector, no automatic approval."""
from collections import defaultdict
from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
import json
import logging
import os
import smtplib
import ssl

from app.services import accounts, incidents, intelligence
from app.services.detection_engine import behavior_ml
from app.services.playbooks import CATALOG

LOG = logging.getLogger(__name__)


def context(archive=False):
    model = behavior_ml.latest()
    windows = {}
    if model and (model["source"] == "Wazuh Indexer" or archive):
        for w in model["windows"]:
            if w["score"] > model["threshold"]:
                windows[w["agent"], w["hour"]] = {
                    "run": model["id"], "hour": w["hour"], "score": w["score"],
                    "threshold": model["threshold"], "fingerprint": w["fingerprint"]}
    signals = defaultdict(list)
    if intelligence.path().exists():
        for item in intelligence.report()["items"]:
            if item["status"] not in ("malicious", "suspicious"):
                continue
            for ident in item["detections"]:
                signals[ident].append(dict(status=item["status"], sources=item["sources"],
                    digest=hashlib.sha256(item["value"].encode()).hexdigest()))
    return windows, signals


def assess(row, events, windows, signals):
    matching = None
    for event in events:
        try:
            t = datetime.fromisoformat(event["event_timestamp"])
        except (TypeError, ValueError):
            continue
        if not t.tzinfo:
            continue
        hour = t.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0).isoformat()
        match = windows.get((row["agent_id"], hour))
        if match and (not matching or match["score"] > matching["score"]):
            matching = match
    hits = signals.get(row["id"], [])
    malicious = any(h["status"] == "malicious" for h in hits)
    bonus = 20 if malicious else 5 if hits else 0
    base = float(row["risk_score"] or 0)
    score = round(min(100, base + bonus + (10 if matching else 0)), 2)
    books = [b.id for b in CATALOG.values() if b.source == "wazuh" and row["rule_id"] in b.selectors]
    if malicious:
        books.append("ioc-review")
    if matching:
        books.append("ml-review")
    return dict(detection=row["id"], rule=row["rule_id"], base=base, score=score, ml=matching,
                ml_bonus=10 if matching else 0, ti_bonus=bonus, ti=hits[:20], books=books,
                events=len(events), eligible=bool(events and score >= 70 and books))


def process(user, rid, ids=None, archive=False, *, allow_email=True):
    from app.api.incidents import Create
    with incidents.connection() as db:
        rows = db.execute("""SELECT id,agent_id,risk_score,rule_id FROM detections
            WHERE status='open' AND (? IS NULL OR id IN (SELECT value FROM json_each(?)))
            ORDER BY last_seen DESC,id DESC LIMIT 2000""",
            (None if ids is None else 1, json.dumps(ids))).fetchall()
        if not rows:
            return {"examined": 0, "created": 0, "duplicates": 0}
        sources = defaultdict(list)
        for e in db.execute("""SELECT detection_id,event_timestamp FROM detection_events
            WHERE detection_id IN (SELECT value FROM json_each(?)) ORDER BY id""",
            (json.dumps([r["id"] for r in rows]),)):
            sources[e["detection_id"]].append(e)
    windows, signals = context(archive)
    created = duplicates = 0
    notices = []
    for row in rows:
        x = assess(row, sources[row["id"]], windows, signals)
        if not x["eligible"]:
            continue
        priority = "critical" if x["score"] >= 90 else "high"
        description = (f"Priorité {x['score']}/100 · base {x['base']} + ML {x['ml_bonus']} + TI {x['ti_bonus']}. "
                       f"{x['events']} événement(s). Investigation requise, attaque non confirmée. "
                       f"Playbooks proposés : {', '.join(x['books'])}.")
        body = Create(title=f"SOAR · {row['rule_id']} · détection #{row['id']}",
                      severity=priority, category="SOAR", description=description,
                      detection_ids=[row["id"]])
        result = incidents.create(user, rid, body, automation=x)
        if result["replayed"]:
            duplicates += 1
        else:
            created += 1
            notices.append((result["id"], priority))
    if notices and not archive and allow_email:
        notify(notices, user, rid)
    return dict(examined=len(rows), created=created, duplicates=duplicates)


def notify(notices, user, rid):
    if os.getenv("SOAR_EMAIL") != "1":
        return
    status = 502
    try:
        mail = EmailMessage()
        mail["From"] = os.environ["SMTP_FROM"]
        mail["To"] = os.environ["SMTP_ADMIN"]
        mail["Subject"] = f"CloudSentinel · {len(notices)} nouveau(x) incident(s)"
        mail.set_content("Consultez la console SOC.\n" + "\n".join(
            f"{ident} · {severity} · OPEN" for ident, severity in notices))
        with smtplib.SMTP_SSL(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "465")),
                              timeout=5, context=ssl.create_default_context()) as client:
            if os.getenv("SMTP_USER"):
                client.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            client.send_message(mail)
        status = 200
    except (KeyError, OSError, ValueError, smtplib.SMTPException):
        LOG.warning("Notification SMTP non remise.")
    finally:
        accounts.audit("soar.email", status, rid, user["id"], best_effort=True)


def automatic(user, rid, persisted):
    ids = [r["detection_id"] for r in persisted if r.get("saved")]
    if not ids:
        return
    try:
        outcome = process(user, rid, ids)
        accounts.audit("soar.ingestion", 200, rid, user["id"], best_effort=True)
        return outcome
    except Exception:
        LOG.warning("Triage SOAR incomplet, réévaluation requise.")
        accounts.audit("soar.ingestion", 500, rid, user["id"], best_effort=True)


def inbox(user, offset=0):
    with incidents.connection() as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='soar_reads'").fetchone()
        seen = ("EXISTS(SELECT 1 FROM soar_reads r WHERE r.actor_id=:actor AND r.incident_id=i.id)"
                if exists else "0")
        params = {"actor": user["id"], "offset": offset}
        counts = db.execute(f"SELECT COUNT(*),COUNT(*) FILTER(WHERE NOT {seen}) FROM incidents i", params).fetchone()
        records = db.execute(f"""SELECT i.id,i.title,i.severity,i.status,i.created_at,{seen} AS seen,
            (SELECT payload FROM incident_timeline WHERE incident_id=i.id AND kind='soar.created' LIMIT 1) AS triage
            FROM incidents i ORDER BY seen,i.created_at DESC,i.id LIMIT 10 OFFSET :offset""", params)
        items = []
        for r in records:
            item = dict(r)
            item["seen"] = bool(item["seen"])
            item["triage"] = json.loads(item["triage"]) if item["triage"] else None
            items.append(item)
        return dict(total=counts[0], unread=counts[1], items=items)


def mark(user, ident, seen):
    with incidents.connection(True) as db:
        incidents.visible(db, ident, user)
        db.execute("""CREATE TABLE IF NOT EXISTS soar_reads(
            actor_id INTEGER NOT NULL REFERENCES security_users(id),
            incident_id TEXT NOT NULL REFERENCES incidents(id), at TEXT NOT NULL,
            PRIMARY KEY(actor_id,incident_id))""")
        if seen:
            db.execute("INSERT OR IGNORE INTO soar_reads VALUES(?,?,?)", (user["id"], ident, incidents.now()))
        else:
            db.execute("DELETE FROM soar_reads WHERE actor_id=? AND incident_id=?", (user["id"], ident))
    return {"seen": seen}
