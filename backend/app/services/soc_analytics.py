"""Agrégats explicites du SOC, indépendants des routes et du rendu."""
from datetime import timedelta

from app.services import incidents, soc


def buckets(start, end, hours, records, keys):
    step = timedelta(hours=hours)
    totals = {key: {} for key in keys}
    for row in records:
        elapsed = row["elapsed"]
        if elapsed is None or elapsed < 0:
            continue
        index = int(elapsed // step.total_seconds())
        series = totals[row["series"]]
        series[index] = series.get(index, 0) + row["total"]
    return [
        {"start": start + step * index, "end": min(end, start + step * (index + 1)),
         "counts": {key: series.get(index, 0) for key, series in totals.items()}}
        for index in range(-(-(end - start) // step))
    ]


def mitre_timeline(start, end, hours, technique):
    with soc.connection() as db:
        records = soc.rows(db, """
            WITH observed AS (
                SELECT DISTINCT d.id,d.last_seen,j.value AS technique
                FROM detections d
                CROSS JOIN json_each(CASE WHEN json_valid(d.mitre_json) THEN d.mitre_json ELSE '[]' END) j
                WHERE (j.key='technique_id' OR typeof(j.key)='integer')
                  AND j.type='text'
                  AND (j.value GLOB 'T[0-9][0-9][0-9][0-9]'
                    OR j.value GLOB 'T[0-9][0-9][0-9][0-9].[0-9][0-9][0-9]')
                  AND (? IS NULL OR j.value=?)
                  AND julianday(d.last_seen)>=julianday(?) AND julianday(d.last_seen)<julianday(?)
            ),
            selected AS (SELECT technique FROM observed GROUP BY technique ORDER BY count(*) DESC,technique LIMIT 20)
            SELECT o.technique AS series,
                   CAST(round((julianday(o.last_seen)-julianday(?))*86400,3)/? AS INTEGER)*? AS elapsed,
                   count(*) AS total
            FROM observed o JOIN selected s ON s.technique=o.technique GROUP BY series,elapsed
        """, (technique, technique, start.isoformat(), end.isoformat(), start.isoformat(), hours*3600, hours*3600))
    keys = [technique] if technique else sorted({row["series"] for row in records})
    return {"source": "wazuh", "techniques": keys, "technique_limit": 20,
            "buckets": buckets(start, end, hours, records, keys)}


def posture_groups(group, scope):
    dimensions = {
        "service": "f.service", "region": "f.region", "severity": "f.severity",
        "provenance": "json_extract(f.payload_json,'$.provenance')",
        "resource_type": """(SELECT a.kind FROM cloud_assets a
                       WHERE a.scope=f.scope AND a.resource_id=f.resource_id
                       ORDER BY a.observed_at DESC,a.id LIMIT 1)""",
    }
    if group == "status":
        dimension = "f.status"
    else:
        dimension = dimensions[group]
    with soc.connection() as db:
        return soc.rows(db, f"""
            WITH latest AS (
                SELECT f.*, row_number() OVER(PARTITION BY source,scope,control,resource_id
                    ORDER BY observed_at DESC,run_id DESC,id DESC) AS ranking
                FROM cloud_findings f WHERE (? IS NULL OR f.scope=?)
            )
            SELECT {dimension} AS value,f.status,count(*) AS total,max(f.observed_at) AS last_observed_at
            FROM latest f
            WHERE ranking=1 AND json_extract(f.payload_json,'$.tracking_status')<>'archived'
            GROUP BY value,f.status ORDER BY total DESC,value,f.status LIMIT 100
        """, (scope, scope))


def incident_metrics(user, start, end, hours):
    with incidents.connection() as db:
        filters = incidents.visibility(user)
        iso = (start.isoformat(), end.isoformat())
        template = """
            SELECT ? AS series, CAST(round((julianday({field})-julianday(?))*86400,3)/? AS INTEGER)*? AS elapsed,
                   count(*) AS total FROM incidents
            WHERE (?=1 OR assigned_to=? OR created_by=?)
              AND (?='created_at' OR status IN ('RESOLVED','CLOSED'))
              AND julianday({field})>=julianday(?) AND julianday({field})<julianday(?) GROUP BY elapsed
        """
        records = []
        for field in ("created_at", "resolved_at"):
            records += soc.rows(db, template.format(field=field),
                (field, iso[0], hours*3600, hours*3600, *filters, field, *iso))
        metrics = dict(db.execute("""
            WITH population AS (
                SELECT i.*,
                  (SELECT min(julianday(t.at)) FROM incident_timeline t
                   WHERE t.incident_id=i.id AND kind='transition'
                     AND json_extract(t.payload,'$.next')='IN_PROGRESS') AS first_ack,
                  EXISTS(SELECT 1 FROM incident_timeline t WHERE t.incident_id=i.id AND kind='transition'
                     AND (json_extract(t.payload,'$.next')='OPEN' OR
                          (json_extract(t.payload,'$.previous')='RESOLVED' AND
                           json_extract(t.payload,'$.next')='IN_PROGRESS'))) AS reopened
                FROM incidents i WHERE (?=1 OR assigned_to=? OR created_by=?)
                  AND julianday(i.created_at)>=julianday(?) AND julianday(i.created_at)<julianday(?)
            ), durations AS (
                SELECT CASE WHEN first_ack>=julianday(created_at)
                       THEN (first_ack-julianday(created_at))*86400 END AS acknowledge,
                       CASE WHEN reopened=0 AND status IN ('RESOLVED','CLOSED')
                         AND julianday(resolved_at)>=julianday(created_at)
                       THEN (julianday(resolved_at)-julianday(created_at))*86400 END AS resolve
                FROM population
            )
            SELECT count(acknowledge) AS mtta_eligible, round(avg(acknowledge),3) AS mtta_seconds,
                   count(resolve) AS mttr_eligible, round(avg(resolve),3) AS mttr_seconds FROM durations
        """, (*filters, *iso)).fetchone())
        attribution = soc.rows(db, """
            SELECT CASE WHEN ?=1 THEN assigned_to ELSE NULL END AS analyst_id,
                   assigned_to IS NOT NULL AS assigned,count(*) AS total FROM incidents
            WHERE (?=1 OR assigned_to=? OR created_by=?)
              AND julianday(created_at)>=julianday(?) AND julianday(created_at)<julianday(?)
            GROUP BY analyst_id,assigned ORDER BY total DESC,analyst_id LIMIT 100
        """, (filters[0], *filters, *iso))
        workflow = dict(db.execute("""
            WITH visible AS (
                SELECT id FROM incidents WHERE (?=1 OR assigned_to=? OR created_by=?)
            )
            SELECT
              (SELECT count(*) FROM response_approvals a JOIN visible v ON v.id=a.incident_id
                WHERE julianday(a.requested_at)>=julianday(?) AND julianday(a.requested_at)<julianday(?)) AS requests,
              (SELECT count(*) FROM playbook_runs r JOIN response_approvals a ON a.id=r.approval_id
                JOIN visible v ON v.id=a.incident_id
                WHERE julianday(r.at)>=julianday(?) AND julianday(r.at)<julianday(?)) AS simulations
        """, (*filters, *iso, *iso)).fetchone())
    return {"buckets": buckets(start, end, hours, records, ("created_at", "resolved_at")),
            "durations": metrics, "attribution": attribution, "workflow": workflow}
