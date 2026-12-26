"""Lectures de supervision sur les données effectivement persistées."""
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager

from app.services import database
from app.services.detection_engine.correlation_engine import AUTH_RULE_SCORE
from app.services.detection_engine.risk_scorer import RiskScorer
from app.services.cloud_store import CloudNotReady


@contextmanager
def connection():
    with database.get_connection() as db:
        if db.execute("PRAGMA user_version").fetchone()[0] not in (5, 6, 7):
            raise CloudNotReady()
        db.execute("BEGIN")
        yield db


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def overview(include_cloud):
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with connection() as db:
        summary = dict(db.execute("""
            SELECT count(*) AS total, count(CASE WHEN julianday(last_seen)>=julianday(?) THEN 1 END) AS recent_24h
            FROM detections
        """, (since,)).fetchone())
        summary["severity"] = rows(db, "SELECT severity,count(*) AS total FROM detections GROUP BY severity")
        summary["rules"] = rows(db, """
            SELECT rule_id,count(*) AS total FROM detections GROUP BY rule_id ORDER BY total DESC,rule_id LIMIT 100
        """)
        summary["cloud"] = None
        if include_cloud:
            summary["cloud"] = dict(db.execute("""
                SELECT (SELECT count(*) FROM cloud_assets) AS inventoried_assets,
                       (SELECT count(*) FROM cloud_findings) AS recorded_findings,
                       (SELECT count(*) FROM cloud_assessments WHERE detected=1) AS detections
            """).fetchone())
        return summary


def timeline(start, end, hours, source, severity):
    data = []
    step = timedelta(hours=hours)
    count = -(-(end - start) // step)
    pattern = "julianday(last_seen)" if source == "wazuh" else "julianday(e.event_at)"
    if source == "wazuh":
        query = "detections WHERE (? IS NULL OR severity=?)"
    else:
        query = "cloud_assessments a JOIN cloud_events e ON e.id=a.event_id WHERE a.detected=1 AND (? IS NULL OR ? IS NULL)"
    with connection() as db:
        for row in db.execute(f"""
            SELECT CAST(round(({pattern}-julianday(?))*86400,3)/? AS INTEGER) AS bucket,count(*) AS total
            FROM {query} AND {pattern}>=julianday(?) AND {pattern}<julianday(?) GROUP BY bucket
        """, (start.isoformat(), int(step.total_seconds()), severity, severity, start.isoformat(), end.isoformat())):
            data.append((row["bucket"], row["total"]))
    counts = dict(data)
    return [{"start": start + i * step, "end": min(start + (i + 1) * step, end),
             "count": counts.get(i, 0)} for i in range(count)]


def risks(include_cloud):
    tables = {"historical_unversioned": ("detections", "1")}
    if include_cloud:
        tables["2.0-cloud"] = ("cloud_assessments", "detected=1")
    with connection() as db:
        return {version: dict(db.execute(f"""
            SELECT count(risk_score) AS count, min(risk_score) AS minimum, max(risk_score) AS maximum,
                   avg(risk_score) AS mean, count(CASE WHEN risk_score<40 THEN 1 END) AS low,
                   count(CASE WHEN risk_score>=40 AND risk_score<70 THEN 1 END) AS medium,
                   count(CASE WHEN risk_score>=70 AND risk_score<85 THEN 1 END) AS high,
                   count(CASE WHEN risk_score>=85 THEN 1 END) AS critical
            FROM {table} WHERE {condition}
        """).fetchone()) for version, (table, condition) in tables.items()}


def mitre():
    with connection() as db:
        return rows(db, """
            SELECT j.value AS technique, d.rule_id, count(DISTINCT d.id) AS total
            FROM detections d, json_each(CASE WHEN json_valid(d.mitre_json) THEN d.mitre_json ELSE '[]' END) j
            WHERE j.type='text' AND j.value GLOB 'T[0-9][0-9][0-9][0-9]*'
            GROUP BY j.value,d.rule_id ORDER BY total DESC,technique,d.rule_id LIMIT 200
        """)


def detections(limit, offset, filters, order):
    fields = {"rule_id": "rule_id", "severity": "severity", "agent": "agent_id", "username": "username",
              "min_risk": "risk_score >=", "max_risk": "risk_score <="}
    clauses, args = [], []
    for key, column in fields.items():
        if filters.get(key) is not None:
            clauses.append(f"{column} {'=' if key not in ('min_risk','max_risk') else ''} ?")
            args.append(filters[key])
    for key, operator in (("start", ">="), ("end", "<")):
        if filters.get(key) is not None:
            clauses.append(f"julianday(last_seen){operator}julianday(?)")
            args.append(filters[key].isoformat())
    if filters.get("technique"):
        clauses.append("""EXISTS (SELECT 1 FROM json_each(
            CASE WHEN json_valid(mitre_json) THEN mitre_json ELSE '[]' END) WHERE value=?)""")
        args.append(filters["technique"])
    condition = " AND ".join(clauses) or "1"
    sort = {"recent": "last_seen DESC,id DESC", "risk": "risk_score DESC,last_seen DESC,id DESC"}[order]
    with connection() as db:
        return rows(db, f"""
            SELECT id,rule_id,rule_name,category,severity,risk_score,first_seen,last_seen,agent_id,username
            FROM detections WHERE {condition} ORDER BY {sort} LIMIT ? OFFSET ?
        """, (*args, limit, offset))


def detail(identifier):
    with connection() as db:
        found = rows(db, """
            SELECT id,rule_id,rule_name,category,severity,risk_score,first_seen,last_seen,agent_id,username,
                   mitre_json,status,occurrence_count,message AS description FROM detections WHERE id=?
        """, (identifier,))
        if not found:
            return None
        evidence = rows(db, """
            SELECT source_event_id,event_timestamp FROM detection_events
            WHERE detection_id=? ORDER BY event_timestamp DESC,id DESC LIMIT 101
        """, (identifier,))
        item = found[0]
        # The v7 schema stores the score, not the inputs used at ingestion.
        reconstructed = None
        if (item["rule_id"] == "CS-AUTH-001" and item["severity"] == "high"
                and (item["occurrence_count"] or 0) >= 5):
            candidate = RiskScorer().score({**item, "risk_score": AUTH_RULE_SCORE})
            if candidate["risk_score"] == item["risk_score"]:
                reconstructed = candidate
        return {**item, "source": "wazuh", "score_version": None, "factors": None,
                "reconstructed_risk": reconstructed,
                "evidence": evidence[:100], "evidence_truncated": len(evidence)>100}


def assets(limit, offset, service, region, resource, provenance):
    with connection() as db:
        return rows(db, """
            SELECT id,source,scope,resource_id,region,service,kind,name,observed_at,status,
                   json_extract(payload_json,'$.provenance') AS provenance
            FROM cloud_assets
            WHERE (? IS NULL OR service=?) AND (? IS NULL OR region=?)
              AND (? IS NULL OR resource_id=?)
              AND (? IS NULL OR json_extract(payload_json,'$.provenance')=?)
            ORDER BY observed_at DESC,id DESC LIMIT ? OFFSET ?
        """, (service,service,region,region,resource,resource,provenance,provenance,limit,offset))
