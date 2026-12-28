"""Contrats HTTP SOC et exports limités."""
import csv
from datetime import datetime, timedelta, timezone
from io import StringIO
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.api.cloud import read
from app.core.permissions import require
from app.services import accounts, cloud_store, operations, soc, soc_analytics
from app.services.collectors.base import SOURCES
from app.services.mitre_coverage import catalog_coverage

router = APIRouter(prefix="/api", tags=["Supervision SOC"])
Reader = Annotated[dict, Depends(require("read"))]
Operator = Annotated[dict, Depends(require("cloud_read"))]
Severity = Literal["low", "medium", "high", "critical"]


def bounds(start, end, hours=24):
    if start is None and end is None:
        end = datetime.now(timezone.utc).replace(microsecond=0)
        return end - timedelta(hours=hours), end
    if not start or not end or start.tzinfo is None or end.tzinfo is None:
        raise HTTPException(422, "Deux dates avec fuseau sont requises.")
    if not timedelta(0) < end - start <= timedelta(days=31):
        raise HTTPException(422, "La période doit être positive et limitée à 31 jours.")
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


class Search:
    def __init__(self, rule_id: str | None = Query(None, max_length=80), severity: Severity | None = None,
                 agent: str | None = Query(None, max_length=128), username: str | None = Query(None, max_length=128),
                 technique: str | None = Query(None, pattern=r"^T[0-9]{4}(\.[0-9]{3})?$"),
                 min_risk: float | None = Query(None, ge=0, le=100),
                 max_risk: float | None = Query(None, ge=0, le=100),
                 start: datetime | None = None, end: datetime | None = None,
                 sort: Literal["recent", "risk"] = "recent",
                 offset: int = Query(0, ge=0, le=10000), limit: int = Query(50, ge=1, le=100)):
        if min_risk is not None and max_risk is not None and min_risk > max_risk:
            raise HTTPException(422, "Bornes de risque invalides.")
        if start is not None or end is not None:
            start, end = bounds(start, end)
        self.filters = dict(rule_id=rule_id, severity=severity, agent=agent, username=username,
                            technique=technique, min_risk=min_risk, max_risk=max_risk, start=start, end=end)
        self.sort, self.offset, self.limit = sort, offset, limit

    def items(self):
        return read(soc.detections, self.limit, self.offset, self.filters, self.sort)


@router.get("/dashboard/overview")
def overview(user: Reader):
    return read(soc.overview, user["role"] != "observer")


@router.get("/dashboard/timeline")
def timeline(user: Reader, period: Literal["24h", "7d", "30d"] = "24h",
             bucket: Literal["hour", "day", "week"] = "hour", severity: Severity | None = None,
             source: Literal["wazuh", "cloud"] = "wazuh",
             start: datetime | None = None, end: datetime | None = None):
    if source == "cloud" and user["role"] == "observer":
        raise HTTPException(403, "Permission insuffisante.")
    if source == "cloud" and severity is not None:
        raise HTTPException(422, "Filtre de sévérité indisponible pour cette source.")
    start, end = bounds(start, end, {"24h": 24, "7d": 168, "30d": 720}[period])
    return {"source": source, "buckets": read(soc.timeline, start, end,
             {"hour": 1, "day": 24, "week": 168}[bucket], source, severity)}


@router.get("/dashboard/risk")
def risk(user: Reader):
    return {"versions": read(soc.risks, user["role"] != "observer")}


@router.get("/dashboard/mitre")
def mitre(user: Reader):
    return {"source": "wazuh", "items": read(soc.mitre)}


@router.get("/dashboard/mitre/coverage")
def mitre_coverage(user: Operator):
    return read(catalog_coverage)


@router.get("/dashboard/mitre/timeline")
def mitre_timeline(user: Reader, start: datetime | None = None, end: datetime | None = None,
                   technique: str | None = Query(None, pattern=r"^T[0-9]{4}(\.[0-9]{3})?$"),
                   source: Literal["wazuh"] = "wazuh", bucket: Literal["hour", "day"] = "day"):
    start, end = bounds(start, end, 168)
    return read(soc_analytics.mitre_timeline, start, end, 1 if bucket == "hour" else 24, technique)


@router.get("/dashboard/posture")
def posture(user: Operator, scope: str | None = Query(None, max_length=120)):
    counts = read(cloud_store.posture, scope)
    scored = counts.get("PASS", 0) + counts.get("FAIL", 0)
    return {"counts": counts, "evaluated": scored,
            "compliance_rate": counts.get("PASS", 0) / scored if scored else None}


@router.get("/dashboard/posture/groups")
def posture_groups(user: Operator, scope: str | None = Query(None, max_length=120),
                   group: Literal["service", "region", "resource_type", "severity", "provenance", "status"] = "service"):
    return {"group": group, "limit": 100, "items": read(soc_analytics.posture_groups, group, scope)}


@router.get("/dashboard/incidents/metrics")
def incident_metrics(user: Operator, start: datetime | None = None, end: datetime | None = None,
                     bucket: Literal["hour", "day"] = "day"):
    start, end = bounds(start, end, 168)
    return read(soc_analytics.incident_metrics, user, start, end, 1 if bucket == "hour" else 24)


@router.get("/dashboard/sources")
async def sources(request: Request, user: Operator):
    return {"sources": list(SOURCES.values()), "wazuh_readiness": await request.app.state.readiness.ready(),
            "ingestion": operations.ingestion_status(),
            "runs": read(cloud_store.list_records, "runs", limit=10, offset=0)}


@router.get("/detections/search")
def search(user: Operator, query: Search = Depends()):
    return {"items": query.items(), "limit": query.limit, "offset": query.offset}


@router.get("/dashboard/assets")
def assets(user: Operator, limit: int = Query(50, ge=1, le=100),
           offset: int = Query(0, ge=0, le=10000), region: str | None = Query(None, max_length=32),
           resource: str | None = Query(None, max_length=512),
           service: Literal["iam", "s3", "ec2"] | None = None,
           provenance: Literal["synthetic", "authorized_export", "localstack", "moto"] | None = None):
    return {"items": read(soc.assets, limit, offset, service, region, resource, provenance),
            "limit": limit, "offset": offset}


@router.get("/detections/{identifier:int}")
def detail(identifier: int, user: Operator):
    result = read(soc.detail, identifier)
    if result is None:
        raise HTTPException(404, "Détection inconnue.")
    return result


def csv_cell(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                   or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


def report(request, user, title, items, filters, format):
    accounts.audit("report." + title, 200, request.state.request_id, user["id"])
    generated = datetime.now(timezone.utc).isoformat()
    if format == "json":
        return {"version": 1, "generated_at": generated, "filters": filters, "items": items}
    stream = StringIO()
    metadata = {"format_version": 1, "generated_at": generated}
    if items:
        writer = csv.DictWriter(stream, fieldnames=[*metadata, *items[0]])
        writer.writeheader()
        for item in items:
            writer.writerow({**metadata, **{key: csv_cell(value) for key, value in item.items()}})
    else:
        csv.writer(stream).writerow(metadata)
    return Response(stream.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{title}.csv"'})


@router.get("/reports/detections")
def report_detections(request: Request, user: Operator, query: Search = Depends(),
                      format: Literal["json", "csv"] = "json"):
    items = [{"source": "wazuh", **row} for row in query.items()]
    return report(request, user, "detections", items,
                  {**query.filters, "sort": query.sort, "offset": query.offset, "limit": query.limit}, format)


@router.get("/reports/cloud/{collection}")
def report_cloud(collection: Literal["assets", "findings"], request: Request, user: Operator,
                 format: Literal["json", "csv"] = "json", limit: int = Query(50, ge=1, le=100),
                 offset: int = Query(0, ge=0, le=10000), scope: str | None = Query(None, max_length=120),
                 service: str | None = Query(None, max_length=80)):
    filters = dict(limit=limit, offset=offset, scope=scope, service=service)
    items = read(cloud_store.list_records, collection, **filters)
    return report(request, user, collection, [{key: val for key, val in row.items() if key != "payload"}
                                              for row in items], filters, format)
