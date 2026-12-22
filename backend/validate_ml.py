"""Read an existing Wazuh archive without extracting, writing or logging raw records."""
import gzip
import json
import sys
import tarfile
from pathlib import Path
from app.services.detection_engine import behavior_ml as ml


def replay(archive):
    import numpy as np
    events = []
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar:
            if m.isfile() and "/alerts/" in m.name and m.name.endswith((".json", ".json.gz")):
                raw = tar.extractfile(m).read()
                if m.name.endswith(".gz"):
                    raw = gzip.decompress(raw)
                events.extend(json.loads(line.decode("utf8", "surrogateescape"))
                              for line in raw.splitlines() if line.strip())
    metrics = {}

    def probe(score, threshold, x):
        # Independent artificial windows with a concentrated 4625 burst.
        for key, matrix in [("median_reference", [np.median(x, axis=0)]),
                            ("synthetic", [[n,n,1,n,1,5,n] for n in (10,50,100,500)])]:
            y = score(matrix)
            metrics[key] = dict(scores=y.tolist(), flagged=int(sum(y > threshold)))

    r = ml.evaluate(events, "Archive Wazuh · rejeu historique", probe=probe)
    metrics.update({k:v for k,v in r.items() if k not in ("windows", "id", "created")})
    metrics["validation"] = len(r["windows"])
    metrics["validation_rate"] = r["anomalies"]/metrics["validation"]
    print(json.dumps(metrics, indent=2), flush=True)
    return r


if __name__ == "__main__":
    replay(Path(sys.argv[1]))
