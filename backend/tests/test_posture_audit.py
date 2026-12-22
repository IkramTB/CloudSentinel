from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
import pytest
from app.services import cspm, database
from app.services.collectors.inventory import InventoryImport, collect_inventory, allows_internet, NetworkPermission
from app.services.collectors.localstack import aged_key, broad_allow, LocalStackCollector, CollectorUnavailable
from test_incidents import workflow
from test_cloud_advanced import advanced
from test_cloud import cloud
from test_security import secured, add_user, sign_in

URL = "/api/cloud/audits"


def sample(resources,service="ec2"):
    return collect_inventory(InventoryImport(account_id=cspm.ACCOUNT,region=cspm.REGION,provenance="synthetic",
        service=service,observed_at=datetime.now(timezone.utc),resources=resources),source="moto",lab=True)


def snapshot(exposed):
    rules = None if exposed is None else ([dict(protocol="tcp",first_port=22,last_port=22,
                                              cidrs=["::/0"])] if exposed else [])
    return sample([dict(resource_id="sg-a",kind="security_group",name="lab",ingress=rules)])


def test_manual_periodic_and_soar(workflow,monkeypatch):
    c,admin = workflow
    state = [False]
    monkeypatch.setattr(cspm,"collect",lambda:([snapshot(state[0])],{}))
    def run():
        r = c.post(URL+"/run",headers=admin)
        assert r.status_code == 200
        return r.json()
    assert run()["score"] == 100
    assert c.post(URL+"/schedule",headers=admin,json={"minutes":1}).status_code == 422
    assert c.post(URL+"/schedule",headers=admin,json={"minutes":5}).status_code == 200
    assert cspm.tick() is None
    with database.get_connection() as db:
        db.execute("UPDATE cspm_plan SET due=1")
    state[0]=True
    r = cspm.tick()
    assert (r["mode"],r["changes"],r["new"],r["score"]) == ("periodic",1,1,50)
    ident = r["critical"][0]["incident"]
    assert ident and cspm.tick() is None
    assert run()["critical"][0]["incident"] is None
    with database.get_connection() as db:
        assert db.execute("SELECT count(*) FROM cloud_findings").fetchone()[0]==3
    assert c.get("/api/soar/inbox",headers=admin).json()["unread"] == 1
    url = "/api/incidents/"+ident
    assert c.get(url,headers=admin).json()["cspm"]["book"]=="security-group"
    assert c.post(url+"/transition",headers=admin,json=dict(version=1,status="TRIAGED",reason="Revue")).status_code==200
    prop=c.post(url+"/playbooks",headers=admin,json=dict(version=2,playbook="security-group",reason="Simulation"))
    assert prop.status_code==200
    add_user(c,"admin","cspm-second",admin)
    other=sign_in(c,"cspm-second")
    route="/api/response/approvals/"+prop.json()["id"]
    assert c.post(route+"/approve",headers=other,json={"reason":"Accord"}).status_code==200
    state[0]=None
    unknown=run()
    assert unknown["unknown"]==2 and unknown["score"] is None
    assert c.post(route+"/simulate",headers=admin).status_code==409
    state[0]=True
    assert run()["new"]==0
    state[0]=False
    run()
    state[0]=True
    assert run()["new"]==1
    assert c.get("/api/soar/inbox",headers=admin).json()["total"]==2
    assert c.post(URL+"/schedule",headers=admin,json={"minutes":0}).json()["due"] is None


def test_lock_and_permissions(workflow,monkeypatch):
    c,admin=workflow
    for role in ("observer","analyst"):
        add_user(c,role,"test-"+role,admin)
        h=sign_in(c,"test-"+role)
        assert c.get(URL,headers=h).status_code==(403 if role=="observer" else 200)
        assert c.post(URL+"/run",headers=h).status_code==403
        assert c.post(URL+"/schedule",headers=h,json={"minutes":5}).status_code==403
    assert c.get(URL).status_code==401
    with cspm.exclusive():
        assert c.post(URL+"/run",headers=admin).status_code==409
    def down(*args,**kwargs):
        raise CollectorUnavailable()
    monkeypatch.setattr(LocalStackCollector,"collect",down)
    r=c.post(URL+"/run",headers=admin).json()
    assert r["status"]=="error" and r["score"] is None and len(r["errors"])==3
    c.post(URL+"/schedule",headers=admin,json={"minutes":5})
    with database.get_connection() as db:
        db.execute("UPDATE cspm_plan SET due=1, actor=(SELECT id FROM security_users WHERE role='analyst' LIMIT 1)")
    with pytest.raises(cspm.HTTPException) as e:
        cspm.tick()
    assert e.value.status_code==403 and cspm.status()["due"] is None


def test_checks_and_missing_permissions():
    assert broad_allow({"Statement":[dict(Effect="Allow",Action="*",Resource="*")]})
    assert broad_allow({"Statement":dict(Effect="Allow",Action="*",Resource="*",Condition={"k":1})}) is None
    assert broad_allow({"Statement":dict(Effect="Allow",Action="s3:GetObject",Resource="*")}) is False
    assert aged_key({"AccessKeyMetadata":[dict(Status="Active",CreateDate=datetime.now(timezone.utc)-timedelta(days=91))]})
    assert aged_key({}) is None
    assert allows_internet([NetworkPermission(protocol="tcp",cidrs=["0.0.0.0/0"])],22) is None
    assert allows_internet([NetworkPermission(protocol="-1",cidrs=["malformed"])],22) is None
    assert allows_internet([NetworkPermission(protocol="-1",cidrs=["0:0:0:0:0:0:0:0/0"])],22)
    client=MagicMock()
    client.list_users.return_value={"Users":[dict(Arn="arn:test",UserName="test")]}
    client.list_groups.return_value=client.list_roles.return_value=client.list_policies.return_value={}
    client.list_access_keys.side_effect=PermissionError()
    client.list_mfa_devices.side_effect=PermissionError()
    b=LocalStackCollector(lambda *_:client,simulator="moto").collect(account=cspm.ACCOUNT,region=cspm.REGION,service="iam",limit=5)
    assert len(b.errors)==2 and [i["status"] for i in b.findings]==["UNKNOWN","UNKNOWN"]
    b=sample([dict(name="vol",resource_id="vol",kind="volume",encrypted=False),
              dict(name="vm",resource_id="vm",kind="instance",public_ip=True)])
    assert [i["status"] for i in b.findings]==["FAIL","FAIL"]


def test_s3_unknown_and_iam_rollback(workflow,monkeypatch):
    bucket = sample([dict(kind="bucket",name="test",resource_id="sample",encryption="undetermined")],"s3")
    assert all(f["status"]=="UNKNOWN" for f in bucket.findings)
    policies = sample([dict(kind="policy",name="wide",resource_id="policy-1",unrestricted=True)],"iam")
    monkeypatch.setattr(cspm,"collect",lambda:([policies],{}))
    original = cspm.open_case
    def fail(*args):
        raise RuntimeError("test de transaction")
    monkeypatch.setattr(cspm,"open_case",fail)
    admin={"id":1,"role":"admin"}
    with pytest.raises(RuntimeError):
        cspm.execute(admin,"rollback")
    with database.get_connection() as db:
        assert db.execute("SELECT count(*) FROM cloud_findings").fetchone()[0]==0
    monkeypatch.setattr(cspm,"open_case",original)
    result=cspm.execute(admin,"new")
    assert result["critical"][0]["incident"]
    assert cspm.execute(admin,"second")["new"]==0


def test_bounded_history(workflow,monkeypatch):
    monkeypatch.setattr(cspm,"KEEP",3)
    with cspm.incidents.connection(True) as db:
        for i in range(5):
            cspm.persist(db,{"id":1},str(i),[snapshot(False)],{},"manual")
    assert [i["request"] for i in cspm.status()["history"]]==["4","3","2"]
