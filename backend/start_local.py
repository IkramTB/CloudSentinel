"""Démarrage local WSL, sans création de conteneur ni migration volontaire."""
import asyncio
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import httpx

BASE = "http://127.0.0.1:8001"
STACK = Path(__file__).resolve().parents[1] / "infrastructure/wazuh-docker/single-node"


def docker(*args):
    try:
        return subprocess.run(["docker", *args], cwd=STACK, capture_output=True,
                              text=True, check=True, timeout=45).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        sys.exit("Échec Docker. Vérifier Docker Desktop, WSL et les conteneurs single-node.")


def start_stack():
    docker("info", "--format", "{{.ServerVersion}}")
    stopped = []
    for service in ("indexer", "manager", "dashboard"):
        name = f"single-node-wazuh.{service}-1"
        state = docker("inspect", "-f", "{{.State.Status}}", name)
        bindings = docker("inspect", "-f",
                          "{{range .HostConfig.PortBindings}}{{range .}}{{println .HostIp}}{{end}}{{end}}",
                          name)
        if not bindings or any(ip != "127.0.0.1" for ip in bindings.splitlines()):
            sys.exit(f"Publication réseau inattendue pour {name}.")
        if state in ("created", "exited"):
            stopped.append(name)
        elif state != "running":
            sys.exit(f"État inattendu pour {name} : {state}")
    if stopped:
        docker("start", *stopped)


async def upstream():
    from app.services.operations import Readiness, WazuhClient, IndexerClient
    manager, indexer = await asyncio.gather(
        Readiness.check_upstream(WazuhClient, "get_manager_status"),
        Readiness.check_upstream(IndexerClient, "get_alerts", size=1))
    dashboard = False
    try:
        result = subprocess.run([
            "curl", "--noproxy", "*", "--resolve", "wazuh.dashboard:443:127.0.0.1",
            "--cacert", str(STACK / "config/wazuh_indexer_ssl_certs/root-ca.pem"),
            "-so", "/dev/null", "-w", "%{http_code}", "https://wazuh.dashboard/"
        ], timeout=4, capture_output=True, text=True)
        dashboard = result.returncode == 0 and result.stdout in ("200", "302")
    except subprocess.TimeoutExpired:
        pass
    return [name for name, ok in zip(("Manager", "Indexer", "Dashboard"),
                                      (manager, indexer, dashboard)) if not ok]


def check_api(client):
    schema = client.get("/openapi.json")
    if schema.status_code != 200 or schema.json().get("info", {}).get("title") != "CloudSentinel API":
        sys.exit("Conflit sur 8001 ou Swagger indisponible.")
    for path in ("/docs", "/health", "/health/live", "/health/ready"):
        response = client.get(path)
        if response.status_code != 200:
            return f"{path} HTTP {response.status_code}"
    return None


def main():
    if (sys.argv[1:] != ["--development"] or os.getenv("CLOUDSENTINEL_PROFILE") != "development"
            or os.getenv("CLOUDSENTINEL_DOCS") != "true"):
        sys.exit("Utiliser bash start-local.sh --development")
    if not Path("../database/cloudsentinel.db").is_file():
        sys.exit("Base du laboratoire absente. Démarrage interrompu.")
    try:
        addresses = {a[4][0] for a in socket.getaddrinfo("wazuh.indexer", 9200)}
    except socket.gaierror:
        addresses = set()
    if addresses != {"127.0.0.1"}:
        sys.exit("Vérifier /etc/hosts : 127.0.0.1 wazuh.indexer")
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", 8001))
            existing = False
        except OSError:
            existing = True
    with httpx.Client(base_url=BASE, trust_env=False, timeout=6) as client:
        if existing:
            check_api(client)
        start_stack()
        for _ in range(30):
            failed = asyncio.run(upstream())
            if not failed:
                break
            time.sleep(3)
        else:
            sys.exit("Vérifier TLS, accès et disponibilité : " + ", ".join(failed))
        child = None
        try:
            if not existing:
                child = subprocess.Popen([sys.executable, "-B", "-m", "uvicorn", "app.main:app",
                                          "--host", "127.0.0.1", "--port", "8001"])
            for _ in range(25):
                if child and child.poll() is not None:
                    sys.exit("Uvicorn arrêté. Vérifier le port 8001 et la configuration.")
                try:
                    problem = check_api(client)
                except httpx.HTTPError:
                    problem = "connexion impossible"
                if not problem:
                    print("CloudSentinel prêt", BASE + "/docs", flush=True)
                    if child:
                        child.wait()
                    return
                time.sleep(1)
            sys.exit("API indisponible : " + problem)
        finally:
            if child and child.poll() is None:
                child.terminate()
                child.wait(timeout=10)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (httpx.HTTPError, ValueError, OSError, subprocess.TimeoutExpired):
        sys.exit("Vérifier le port 8001, curl et la configuration locale.")
