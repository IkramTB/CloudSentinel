"""Offline 4625 replay for the temporary demonstration schema only."""
import asyncio
from datetime import datetime
import gzip
import hashlib
import json
import tarfile
from app.services import database, incidents, soar
from app.services.ingestion_service import IngestionService
from validate_ti import ARCHIVE


class Archive:
    def __init__(self):
        unique = {}
        with tarfile.open(ARCHIVE, "r:gz") as tar:
            for m in tar:
                if not m.isfile() or "/alerts/" not in m.name or not m.name.endswith((".json", ".json.gz")):
                    continue
                data = tar.extractfile(m).read()
                if m.name.endswith(".gz"):
                    data = gzip.decompress(data)
                for line in data.splitlines():
                    if not line.strip():
                        continue
                    event = json.loads(line.decode("utf8", "surrogateescape"))
                    win = event.get("data", {}).get("win", {})
                    if str(win.get("system", {}).get("eventID")) != "4625":
                        continue
                    for key in ("targetUserName", "subjectUserName"):
                        value = win.get("eventdata", {}).get(key)
                        if value:
                            win["eventdata"][key] = hashlib.sha256(value.encode()).hexdigest()[:16]
                    ident = "archive-"+hashlib.sha256(event["id"].encode()).hexdigest()
                    stamp = int(datetime.fromisoformat(event["timestamp"]).timestamp()*1000)
                    unique[ident] = dict(_id=ident, _source=event, _index="wazuh-alerts-lab",
                                         sort=[stamp, ident, "wazuh-alerts-lab"])
        self.items = sorted(unique.values(), key=lambda h:h["sort"])

    async def fetch_ingestion_page(self, *, size, cursor, lower, upper):
        rows = [h for h in self.items if cursor is None or h["sort"] > cursor]
        return {"hits": {"total": {"value": len(self.items)}, "hits": rows[:size]}}


def replay(user):
    if database.DATABASE_PATH.name != "lab.db":
        raise RuntimeError("Laboratoire requis")
    with database.get_connection() as db:
        db.execute("INSERT OR IGNORE INTO wazuh_ingestion_scan(id) VALUES(1)")
        db.execute("INSERT OR IGNORE INTO ingestion_checkpoint(id) VALUES(1)")
    source = Archive()
    result = asyncio.run(IngestionService(source).run(size=100, max_pages=20, overlap_seconds=0))
    ids = sorted({r["detection_id"] for r in result["persistence_results"] if r.get("saved")})
    initial = soar.process(user, "archive-4625", ids, archive=True)
    repeated = soar.process(user, "archive-repeat", ids, archive=True)
    with incidents.connection() as db:
        linked = db.execute("""SELECT count(DISTINCT e.source_event_id) FROM detection_events e
            JOIN incident_detections i ON i.detection_id=e.detection_id
            WHERE e.source_event_id LIKE 'archive-%'""").fetchone()[0]
    return dict(historical_4625=len(source.items), processed=result["events_processed"],
                detections=len(ids), linked_events=linked, initial=initial, repeated=repeated)
