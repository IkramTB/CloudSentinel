"""Offline replay of a trusted local archive into a dedicated laboratory database."""
import gzip
import json
from pathlib import Path
import tarfile
import tempfile
from collections import Counter

from app.services import database, intelligence as ti

ARCHIVE = Path(__file__).resolve().parents[1] / "reports/validation_technique_20261220_0014/sauvegarde/wazuh-partiel.tar.gz"


def replay():
    if database.DATABASE_PATH.name != "lab.db":
        raise RuntimeError("Base de laboratoire requise")
    events = {}
    with tarfile.open(ARCHIVE, "r:gz") as tar:
        for m in tar:
            if m.isfile() and "/alerts/" in m.name and m.name.endswith((".json", ".json.gz")):
                data = tar.extractfile(m).read()
                if m.name.endswith(".gz"):
                    data = gzip.decompress(data)
                for line in data.splitlines():
                    if not line.strip():
                        continue
                    e = json.loads(line.decode("utf8", "surrogateescape"))
                    events[e["id"]] = {"_source": e, "_id": "archive:"+e["id"]}
    ti.observe(events.values(), archive=True)
    items = ti.report()["items"]
    return dict(events=len(events), distinct=len(items), kinds=dict(Counter(i["kind"] for i in items)),
                observations=sum(i["count"] for i in items), mitre=sum(bool(i["techniques"]) for i in items),
                verdicts=dict(Counter(i["status"] for i in items)))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        database.DATABASE_DIR = Path(tmp)
        database.DATABASE_PATH = Path(tmp)/"lab.db"
        database.initialize_database()
        print(json.dumps(replay(), indent=2))
