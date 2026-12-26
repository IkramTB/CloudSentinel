"""Contrôles HTTP du laboratoire sans journaliser les corps ni les secrets."""
import getpass
import sys
import warnings

import httpx

ROUTES = ("auth/me", "wazuh/manager/status", "wazuh/agents", "alerts/",
          "detections/", "ingestion/status", "cloud/posture/summary", "dashboard/overview")


def validate(client, username, password):
    response = client.post("auth/login", json={"username": username, "password": password})
    print("login", response.status_code)
    if response.status_code != 200:
        return False
    client.headers["Authorization"] = "Bearer " + response.json()["access_token"]
    ok = True
    try:
        for path in ROUTES:
            response = client.get(path)
            print(path, response.status_code)
            ok &= response.status_code == 200
            if path == "wazuh/agents" and response.status_code == 200:
                active = any(a.get("name") == "CloudSentinel-Windows" and a.get("status") == "active"
                             for a in response.json()["data"]["affected_items"])
                print("CloudSentinel-Windows actif", active)
                ok &= active
    finally:
        code = client.post("auth/logout").status_code
        print("logout", code)
    revoked = client.get("auth/me").status_code
    print("après révocation", revoked)
    return ok and code == 204 and revoked == 401


if __name__ == "__main__":
    warnings.simplefilter("error", getpass.GetPassWarning)
    if not sys.stdin.isatty():
        sys.exit("Terminal interactif requis.")
    try:
        with httpx.Client(base_url="http://127.0.0.1:8001/api/", trust_env=False, timeout=30) as client:
            if client.get("http://127.0.0.1:8001/openapi.json").json()["info"]["title"] != "CloudSentinel API":
                sys.exit("API inattendue.")
            success = validate(client, getpass.getpass("Compte : "), getpass.getpass("Mot de passe : "))
            sys.exit(0 if success else 1)
    except Exception:
        sys.exit("Validation interrompue. Vérifier le serveur et la fermeture de session.")
