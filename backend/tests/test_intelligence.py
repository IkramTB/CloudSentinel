import os
from datetime import timedelta
import json
import httpx
import pytest

from app.services import intelligence as ti, database
from test_security import secured, sign_in, add_user
from test_ingestion_service import alert, FakeIndexer, run, temporary_ingestion

API = "/api/intelligence"
PUBLIC = "8.8.8.8"


def test_normalization():
    value = "AB"*32
    event = {"data": {"srcip": "::ffff:192.168.1.2", "queryName": "ExAmple.COM.",
                      "hashes": "SHA256="+value, "url": "https://private.example/key",
                      "dstip": "not-ip", "hostname": "foo@invalid.org"}}
    assert ti.indicators(event) == [("domain", "example.com"), ("hash", value.lower()), ("ip", "192.168.1.2")]


def test_ingestion_join(temporary_ingestion):
    h = alert("abc", temporary_ingestion-timedelta(minutes=5))
    h["_source"]["data"] = {"srcip": "10.0.0.4"}
    h["_source"]["rule"]["mitre"] = {"id": ["T1112"]}
    run(FakeIndexer([h]))
    ti.automatic([h])
    i = ti.report()["items"][0]
    assert i["count"] == 1 and i["detections"] and "T1112" in i["techniques"]
    assert i["status"] == "unevaluated"


@pytest.fixture
def lab(temporary_ingestion, monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", os.urandom(12).hex())
    monkeypatch.setenv("TI_RELEASED_IPV4", PUBLIC)
    ti.observe([{"_id": "e", "_source": {"data": {"srcip": PUBLIC}}}])
    return 100000


def test_local(lab):
    database.DATABASE_PATH.with_suffix(".ioc.json").write_text(json.dumps([
        dict(kind="ip", value=PUBLIC, status="suspicious", expires=lab+1)]))
    assert ti.report(lab)["items"][0]["status"] == "suspicious"
    assert ti.report(lab+1)["items"][0]["status"] == "unevaluated"


@pytest.mark.parametrize("score,status", [(0,"unknown"), (50,"suspicious"), (95,"malicious")])
def test_reputation(lab, score, status):
    def reply(req):
        assert req.url.host == "api.abuseipdb.com" and req.headers["key"]
        assert dict(req.url.params) == {"ipAddress": PUBLIC, "maxAgeInDays": "90"}
        return httpx.Response(200, json={"data": {"ipAddress": PUBLIC, "abuseConfidenceScore": score}})
    with httpx.Client(transport=httpx.MockTransport(reply)) as c:
        assert ti.fetch(PUBLIC, c, lab) == "ok"
        assert ti.fetch(PUBLIC, c, lab+1) == "cached"
        assert ti.report(lab)["items"][0]["status"] == status
        assert ti.report(lab+21600)["items"][0]["score"] is None


def test_egress(lab, monkeypatch):
    ips = ["10.0.0.1","127.0.0.1","::1","192.168.1.2","169.254.169.254","100.64.0.1","224.1.1.1","172.16.1.1"]
    monkeypatch.setenv("TI_RELEASED_IPV4", ",".join(ips))
    for v in ips+[PUBLIC,"domain.example"]:
        assert ti.fetch(v, None, lab) == "disabled"


def test_drop(lab):
    def reply(req):
        assert str(req.url) == ti.DROP and "key" not in req.headers
        return httpx.Response(200, text='{"cidr":"8.8.8.0/24"}')
    with httpx.Client(transport=httpx.MockTransport(reply)) as c:
        assert ti.fetch("DROP", c, lab) == "ok"
        assert ti.report(lab)["items"][0]["status"] == "malicious"
        assert ti.report(lab+86400)["items"][0]["status"] == "unevaluated"


def test_unavailable(lab):
    def fail(req):
        raise httpx.ConnectTimeout("mock")
    with httpx.Client(transport=httpx.MockTransport(fail)) as c:
        assert ti.fetch(PUBLIC, c, lab) == "unavailable"
        assert ti.fetch(PUBLIC, c, lab+2) == "limited"
    with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(429))) as c:
        assert ti.fetch(PUBLIC, c, lab+12) == "limited"
    assert ti.report(lab)["items"][0]["status"] == "unevaluated"


def test_roles(secured, monkeypatch):
    c = secured
    monkeypatch.setattr(ti, "refresh", lambda s: "cached")
    assert c.get(API).status_code == 401
    admin = sign_in(c)
    for role in ("analyst","observer"):
        add_user(c, role, role+"-ti", admin)
        headers = sign_in(c, role+"-ti")
        assert c.get(API, headers=headers).status_code == (200 if role=="analyst" else 403)
        assert c.post(API+"/DROP", headers=headers).status_code == 403
    assert c.post(API+"/DROP", headers=admin).status_code == 200
