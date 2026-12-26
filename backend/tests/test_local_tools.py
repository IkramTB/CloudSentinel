import subprocess
from pathlib import Path

import httpx
import pytest

import start_local
from validate_local import validate


def test_explicit_development():
    script = Path(start_local.__file__).with_name("start-local.sh")
    assert subprocess.run(["bash", str(script)]).returncode == 2


@pytest.mark.parametrize("state,starts", [("running", 0), ("exited", 1)])
def test_stack(monkeypatch, state, starts):
    calls = []

    def docker(*args):
        if args[0] == "start":
            calls.append(args)
        if args[0] == "inspect":
            return state if "Status" in args[2] else "127.0.0.1"

    monkeypatch.setattr(start_local, "docker", docker)
    start_local.start_stack()
    assert len(calls) == starts
    if starts:
        assert len(calls[0]) == 4


def test_wrong_server():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={}))
    with httpx.Client(base_url=start_local.BASE, transport=transport) as client:
        with pytest.raises(SystemExit, match="Conflit"):
            start_local.check_api(client)


def test_logout_after_failure():
    paths = []

    def handler(request):
        path = request.url.path
        paths.append(path)
        if path.endswith("/login"):
            return httpx.Response(200, json={"access_token": "fixture"})
        if path.endswith("/logout"):
            return httpx.Response(204)
        return httpx.Response(401)

    with httpx.Client(base_url=start_local.BASE + "/api/", transport=httpx.MockTransport(handler)) as client:
        assert not validate(client, "fixture", "fixture")
    assert paths[-2:] == ["/api/auth/logout", "/api/auth/me"]
