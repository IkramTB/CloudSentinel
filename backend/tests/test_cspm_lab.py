"""Contrat du scénario local, sans réseau ni base persistante."""
import json

import httpx
import pytest

import cspm_lab


def test_refuse_autre_simulateur(monkeypatch):
    def reject(name):
        assert name == "moto"
        raise RuntimeError("simulateur inattendu")

    monkeypatch.setattr(cspm_lab, "verify_simulator", reject)
    monkeypatch.setattr(cspm_lab, "local_client", lambda *_: pytest.fail("SDK appelé"))
    with pytest.raises(RuntimeError, match="simulateur inattendu"):
        cspm_lab.seed()


@pytest.mark.parametrize("partial", [False, True])
def test_contrat_collecte(partial):
    services, reads = [], []

    def handler(request):
        if request.method == "POST":
            assert request.url.path == "/api/cloud/collect/moto"
            body = json.loads(request.content)
            services.append(body["service"])
            assert body == dict(account_id="000000000000", region="us-east-1",
                                service=services[-1], limit=10)
            return httpx.Response(200, json={"runs": [{
                "status": "partial" if partial else "ok", "asset_changes": 0, "findings_added": 0}]})
        reads.append(request.url.path)
        return httpx.Response(200, json={"counts": {}, "cloud": {}})

    with httpx.Client(base_url="http://127.0.0.1:8001/api/", transport=httpx.MockTransport(handler)) as api:
        if partial:
            with pytest.raises(RuntimeError, match="incomplète"):
                cspm_lab.collect(api)
            assert services == ["iam"] and not reads
        else:
            cspm_lab.collect(api)
            assert services == ["iam", "s3", "ec2"]
            assert reads == ["/api/" + path for path in cspm_lab.READS]
