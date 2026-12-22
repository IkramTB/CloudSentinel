"""Isolated Moto exercise. Bind our own temporary loopback before creating any fixtures."""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from app.services import cspm, database, soar
from app.services.collectors.localstack import local_client, verify_simulator

ROOT = Path(__file__).resolve().parents[1]
SERVER = """
import threading,sys
import moto.iam.models,moto.s3.models,moto.ec2.models
from moto.server import DomainDispatcherApplication, create_backend_app
from werkzeug.serving import make_server
server=make_server('127.0.0.1',4566,DomainDispatcherApplication(create_backend_app),threaded=True)
threading.Thread(target=server.serve_forever,daemon=True).start()
print('ready',flush=True)
sys.stdin.readline()
server.shutdown()
server.server_close()
"""


@contextmanager
def simulator():
    with tempfile.TemporaryDirectory(dir=ROOT/"reports/cspm") as home:
        command = [ROOT/"reports/block8/lab/.moto-venv/bin/python","-B","-c",SERVER]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                              env={"HOME":home,"TMPDIR":home,"PATH":"/usr/bin:/bin",
                                   "MOTO_ACCOUNT_ID":cspm.ACCOUNT,"AWS_EC2_METADATA_DISABLED":"true"}) as child:
            try:
                if child.stdout.readline().strip() != "ready":
                    raise RuntimeError("Port 4566 occupé ou Moto indisponible")
                verify_simulator("moto")
                yield child
            finally:
                child.stdin.close()


def exercise(admin):
    if database.DATABASE_PATH.name != "lab.db":
        raise RuntimeError("Base temporaire requise")
    with simulator() as child, closing(local_client("ec2",cspm.REGION,read_timeout=150)) as ec2, \
            closing(local_client("iam",cspm.REGION,read_timeout=150)) as iam, closing(local_client("s3",cspm.REGION,read_timeout=150)) as s3:
        for read in (ec2.describe_regions, iam.list_users, s3.list_buckets):
            read()
        group = ec2.create_security_group(GroupName="cspm-lab",Description="Moto isolated test")["GroupId"]
        ec2.create_volume(AvailabilityZone="us-east-1a",Size=1,Encrypted=True)
        iam.create_policy(PolicyName="ReadLab", PolicyDocument=json.dumps({"Version":"2012-10-17",
             "Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::cspm-lab"}]}))
        s3.create_bucket(Bucket="cspm-lab")
        s3.put_public_access_block(Bucket="cspm-lab",PublicAccessBlockConfiguration={
            k:True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")})
        s3.put_bucket_encryption(Bucket="cspm-lab",ServerSideEncryptionConfiguration={"Rules":[
            {"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]})
        s3.put_bucket_versioning(Bucket="cspm-lab",VersioningConfiguration={"Status":"Enabled"})
        baseline = cspm.execute(admin,"moto-baseline")
        if child.poll() is not None:
            raise RuntimeError("Moto arrêté")
        verify_simulator("moto")
        ec2.authorize_security_group_ingress(GroupId=group,IpProtocol="tcp",FromPort=22,ToPort=22,CidrIp="0.0.0.0/0")
        iam.create_user(UserName="lab-user")
        change = cspm.execute(admin,"moto-change")
        repeat = cspm.execute(admin,"moto-repeat")
    out = []
    for result in (baseline, change, repeat):
        out.append({k:v for k,v in result.items() if k!="critical"} |
                   {"critical":[i["control"] for i in result["critical"]],
                    "created":sum(bool(i["incident"]) for i in result["critical"])})
    return {"audits":out,"unread":soar.inbox(admin)["unread"]}


if __name__ == "__main__":
    sys.path.insert(0,str(ROOT/"dashboard/demo"))
    import lab
    with tempfile.TemporaryDirectory(dir=ROOT/"reports/cspm") as tmp:
        lab.schema(Path(tmp)/"lab.db", import_moto=False)
        admin = lab.accounts.create_account("demo-admin",secrets.token_hex(16),"admin","demo",bootstrap=True)
        print(json.dumps(exercise(admin),indent=2))
