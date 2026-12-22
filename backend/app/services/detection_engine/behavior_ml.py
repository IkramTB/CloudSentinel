"""Batch Isolation Forest. No serialized executable models or raw identities."""
import hashlib
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from uuid import uuid4

from app.services import database

FEATURES = ["Alertes", "Échecs 4625", "Comptes distincts", "Pic par compte",
            "Règles distinctes", "Niveau maximal", "Pic par minute"]
UTC = timezone.utc


def aggregate(events, truncated=False):
    groups = defaultdict(list)
    seen = set()
    cutoff = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    for e in events:
        try:
            t = datetime.fromisoformat(e.get("timestamp") or e["@timestamp"])
            agent = str(e["agent"]["id"])
            key = (agent, str(e["id"]))
            if not t.tzinfo or not agent.isdecimal() or not e["id"] or key in seen:
                continue
            t = t.astimezone(UTC)
            if t >= cutoff:
                continue
            win = e.get("data", {}).get("win", {})
            fields = win.get("eventdata", {})
            user = fields.get("targetUserName") or fields.get("subjectUserName")
            row = (t.minute, str(win.get("system", {}).get("eventID")) == "4625",
                   str(user).casefold() if user and user != "-" else None,
                   str(e["rule"]["id"]), int(e["rule"]["level"]), key[1])
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
            continue
        seen.add(key)
        groups[t.replace(minute=0, second=0, microsecond=0), agent].append(row)
    first = min(groups)[0] if groups and truncated else None
    for (hour, agent), rows in sorted(groups.items()):
        if hour == first:
            continue
        minute, failures, users, rules, levels, ids = zip(*rows)
        counts = Counter(u for u in users if u)
        yield dict(hour=hour.isoformat(), agent=agent,
                   values=[len(rows), sum(failures), len(counts), max(counts.values(), default=0),
                           len(set(rules)), max(levels), max(Counter(minute).values())],
                   fingerprint=hashlib.sha256(json.dumps(sorted(ids)).encode()).hexdigest())


def evaluate(events, source, truncated=False, probe=None):
    import numpy as np
    import sklearn
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import RobustScaler

    rows = list(aggregate(events, truncated))
    hours = sorted({r["hour"] for r in rows})
    if len(hours) < 10:
        raise ValueError("Historique insuffisant")
    split = hours[len(hours)*7//10]
    train = [r for r in rows if r["hour"] < split]
    valid = rows[len(train):]
    x = np.array([r["values"] for r in train], dtype=float)
    if not np.ptp(x, axis=0).any():
        raise ValueError("Référence constante")
    scaler = RobustScaler().fit(x)
    model = IsolationForest(n_estimators=200, random_state=42, n_jobs=1).fit(scaler.transform(x))

    def scores(matrix):
        return -model.score_samples(scaler.transform(matrix))

    threshold = float(max(.5, np.quantile(scores(x), .95)))
    if probe is not None:
        probe(scores, threshold, x.copy())
    for r, score in zip(valid, scores([r["values"] for r in valid])):
        delta = scaler.transform([r["values"]])[0]
        r.update(score=float(score), risk="élevé" if score > threshold+.05 else
                 "modéré" if score > threshold else "faible",
                 factors=[int(i) for i in np.argsort(-abs(delta)) if delta[i] and np.ptp(x[:, i])][:3])
    return dict(id=uuid4().hex, created=datetime.now(UTC).isoformat(), source=source,
                version=sklearn.__version__, model="IF-v1", seed=42, trees=200,
                digest=hashlib.sha256(json.dumps(rows).encode()).hexdigest(),
                received=len(events), analyzed=sum(r["values"][0] for r in rows),
                truncated=truncated, train=len(train), start=hours[0], split=split,
                median=scaler.center_.tolist(), features=FEATURES, threshold=threshold,
                anomalies=sum(r["score"] > threshold for r in valid), windows=valid)


def path():
    return database.DATABASE_PATH.with_suffix(".behavior.sqlite3")


def save(report):
    with closing(sqlite3.connect(path())) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("INSERT INTO runs VALUES (?,?)", (report["id"], json.dumps(report)))
    return report


def latest():
    if not path().exists():
        return None
    with closing(sqlite3.connect(path().as_uri()+"?mode=ro", uri=True)) as db:
        row = db.execute("SELECT payload FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None
