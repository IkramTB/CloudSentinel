from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import logging
import sqlite3
import ssl
import time

import certifi
import httpx
import pytest
from fastapi.testclient import TestClient

from app.core import config, http_security
from app.core.security import token_digest
from app.main import create_app
from app.services import accounts, database, operations, security_schema
from app.services.ingestion_store import open_scan


PASSPHRASE = "isolated passphrase for pytest"
NEW_PASSPHRASE = "rotated passphrase for pytest"


@pytest.fixture
def secured(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "security.db")
    monkeypatch.setenv("CLOUDSENTINEL_PROFILE", "production")
    with TestClient(create_app()) as client:
        accounts.create_account("admin-test", PASSPHRASE, "admin", "setup", bootstrap=True)
        yield client


def sign_in(client, name="admin-test", password=PASSPHRASE):
    response = client.post("/api/auth/login", json={"username": name, "password": password})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def add_user(client, role, username, admin):
    response = client.post("/api/users", headers=admin, json={
        "username": username, "password": PASSPHRASE, "role": role,
    })
    assert response.status_code == 201
    return response.json()


@pytest.mark.parametrize("role", ["admin", "analyst", "observer"])
def test_new_user_login_case_and_revocation(secured, role):
    admin = sign_in(secured)
    user = add_user(secured, role, " Mixed.User ", admin)
    assert user["username"] == "mixed.user"
    headers = sign_in(secured, " MIXED.User ")
    me = secured.get("/api/auth/me", headers=headers).json()
    assert (me["id"], me["role"]) == (user["id"], role)
    assert secured.get("/api/users", headers=headers).status_code == (200 if role == "admin" else 403)
    assert secured.post("/api/auth/logout", headers=headers).status_code == 204
    assert secured.get("/api/auth/me", headers=headers).status_code == 401


def test_public_health_and_default_private_routes(secured):
    for path in ("/", "/health", "/health/live"):
        assert secured.get(path).status_code == 200
    for path in ("/api/auth/me", "/api/users", "/api/audit", "/api/alerts/",
                 "/api/detections/", "/api/ingestion/status", "/api/wazuh/agents",
                 "/api/wazuh/manager/status"):
        response = secured.get(path)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
    assert secured.post("/api/detections/run").status_code == 401
    assert secured.post("/api/retention", json={}).status_code == 401
    assert secured.get("/docs").status_code == 404
    assert secured.get("/openapi.json").status_code == 404


def test_login_and_redaction(secured, caplog):
    with caplog.at_level(logging.INFO, logger="cloudsentinel.http"):
        auth = sign_in(secured)
        response = secured.get("/api/auth/me", headers=auth)
    assert response.json()["role"] == "admin"
    assert "password_hash" not in response.json()
    assert response.headers["cache-control"] == "no-store"
    assert len(response.headers["x-request-id"]) == 32
    assert PASSPHRASE not in caplog.text
    assert auth["Authorization"].split()[1] not in caplog.text
    safe_events = [json.loads(record.message) for record in caplog.records
                   if record.name == "cloudsentinel.http"]
    assert any(event["actor_id"] == response.json()["id"] for event in safe_events)
    with database.get_connection() as c:
        row = c.execute("SELECT password_hash FROM security_users").fetchone()
        stored = c.execute("SELECT digest FROM security_sessions").fetchone()[0]
    assert row[0].startswith("scrypt-v1:")
    assert PASSPHRASE not in row[0]
    assert stored == token_digest(auth["Authorization"].split()[1])


def test_authentication_failures_same_response(secured):
    admin = sign_in(secured)
    user = add_user(secured, "observer", "inactive-user", admin)
    assert secured.patch(f"/api/users/{user['id']}", headers=admin,
                         json={"active": False}).status_code == 200
    responses = [
        secured.post("/api/auth/login", json={"username": username, "password": password})
        for username, password in (("admin-test", "incorrect-password"),
                                   ("unknown-user", PASSPHRASE),
                                   ("inactive-user", PASSPHRASE))
    ]
    assert {r.status_code for r in responses} == {401}
    assert len({r.text for r in responses}) == 1


@pytest.mark.parametrize("token", ["broken", "e" * 43, "a.b.c"])
def test_invalid_tokens_rejected(secured, token):
    assert secured.get("/api/auth/me", headers={"Authorization": "Bearer " + token}).status_code == 401


def test_expired_session_and_logout(secured):
    first = sign_in(secured)
    with database.get_connection() as c:
        c.execute("UPDATE security_sessions SET expires_at = 0")
    assert secured.get("/api/auth/me", headers=first).status_code == 401
    second = sign_in(secured)
    assert secured.post("/api/auth/logout", headers=second).status_code == 204
    assert secured.get("/api/auth/me", headers=second).status_code == 401


def test_password_change_revokes_parallel_sessions(secured):
    first = sign_in(secured)
    second = sign_in(secured)
    response = secured.post("/api/auth/change-password", headers=first, json={
        "current_password": PASSPHRASE, "new_password": NEW_PASSPHRASE,
    })
    assert response.status_code == 204
    assert secured.get("/api/auth/me", headers=second).status_code == 401
    assert secured.post("/api/auth/login", json={"username": "admin-test", "password": PASSPHRASE}).status_code == 401
    assert sign_in(secured, password=NEW_PASSPHRASE)


def test_roles_enforced_and_revoked_after_changes(secured):
    admin = sign_in(secured)
    observer = add_user(secured, "observer", "read-test", admin)
    add_user(secured, "analyst", "soc-test", admin)
    read = sign_in(secured, "read-test")
    soc = sign_in(secured, "soc-test")
    assert secured.get("/api/detections/", headers=read).status_code == 200
    assert secured.get("/api/ingestion/status", headers=read).status_code == 403
    assert secured.post("/api/detections/run", headers=read).status_code == 403
    assert secured.get("/api/audit", headers=soc).status_code == 403
    assert secured.get("/api/ingestion/status", headers=soc).status_code == 200
    assert secured.patch(f"/api/users/{observer['id']}", headers=soc,
                         json={"role": "admin"}).status_code == 403
    assert secured.patch(f"/api/users/{observer['id']}", headers=admin,
                         json={"role": "analyst", "active": False}).status_code == 200
    assert secured.get("/api/auth/me", headers=read).status_code == 401
    admin_id = secured.get("/api/auth/me", headers=admin).json()["id"]
    assert secured.patch(f"/api/users/{admin_id}", headers=admin, json={"active": False}).status_code == 409
    assert secured.get("/api/auth/me", headers=admin).json()["active"] == 1
    audit = secured.get("/api/audit", headers=admin).json()["items"]
    assert {"login.success", "access.denied", "user.role_changed", "user.deactivated"} <= {
        entry["event"] for entry in audit
    }


def test_audit_login_failure_and_protected_fields(secured):
    admin = sign_in(secured)
    response = secured.post("/api/auth/login", json={"username": "admin-test", "password": "incorrect"})
    assert response.status_code == 401
    response = secured.post("/api/users", headers=admin, json={
        "username": "bad-user", "password": PASSPHRASE, "role": "analyst", "active": False,
    })
    assert response.status_code == 422
    assert PASSPHRASE not in response.text
    audit = secured.get("/api/audit", headers=admin).json()["items"]
    assert any(row["event"] == "login.denied" and row["status"] == 401 for row in audit)


def test_invalid_input_size_and_no_reflection(secured):
    for body in (
        {"username": "invalid' OR 1=1", "password": PASSPHRASE},
        {"username": "admin-test", "password": "a" * 129},
    ):
        r = secured.post("/api/auth/login", json=body)
        assert r.status_code == 422
        assert r.json() == {"detail": "Entrée invalide."}
    assert secured.post("/api/auth/login", content=b"x" * 17000).status_code == 413


def test_login_rate_limit_and_window_reset(secured, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(http_security, "monotonic", lambda: clock[0])
    secured.app.state.login_clients = http_security.RateLimit(1, 60)
    assert sign_in(secured)
    r = secured.post("/api/auth/login", json={"username": "admin-test", "password": PASSPHRASE})
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    clock[0] = 61
    assert sign_in(secured)


def test_ingestion_limit_and_operational_counters(secured, monkeypatch):
    from app.api import detections

    def unavailable():
        raise config.SecurityConfigurationError("synthetic configuration error")

    monkeypatch.setattr(detections, "IndexerClient", unavailable)
    auth = sign_in(secured)
    secured.app.state.ingestion = http_security.RateLimit(1, 60)
    assert secured.post("/api/detections/run", headers=auth).status_code == 503
    assert secured.post("/api/detections/run", headers=auth).status_code == 429
    summary = secured.get("/api/ingestion/status", headers=auth).json()
    assert summary["audit_outcomes"]["ingestion.error"] == 1
    assert summary["events"] == {"registered": 0, "rejected": 0}


def test_readiness_probes_cached_and_safe(secured, monkeypatch):
    probed = []

    class Healthy:
        async def get_manager_status(self):
            probed.append("manager")
            return {"data": {"affected_items": [{
                daemon: "running" for daemon in
                ("wazuh-analysisd", "wazuh-remoted", "wazuh-db")
            }]}}

        async def get_alerts(self, size):
            probed.append(size)
            return {"hits": {"hits": []}}

        async def close(self):
            pass

    monkeypatch.setattr(operations, "WazuhClient", Healthy)
    monkeypatch.setattr(operations, "IndexerClient", Healthy)
    assert secured.get("/health/ready").json() == {"status": "ready"}
    assert secured.get("/health/ready").status_code == 200
    assert probed == ["manager", 1]

    class Offline(Healthy):
        async def get_manager_status(self):
            raise httpx.ConnectError("internal-service-name")

    monkeypatch.setattr(operations, "WazuhClient", Offline)
    secured.app.state.readiness.checked_at = float("-inf")
    r = secured.get("/health/ready")
    assert r.status_code == 503 and r.json() == {"status": "not_ready"}
    with monkeypatch.context() as patch:
        def unavailable(*args):
            raise sqlite3.OperationalError("test-internal-db")
        patch.setattr(sqlite3, "connect", unavailable)
        assert secured.get("/health/ready").json() == {"status": "not_ready"}


def test_tls_defaults_ca_and_exception_are_fail_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("TLS_TEST_VERIFY_SSL", raising=False)
    monkeypatch.delenv("TLS_TEST_CA_FILE", raising=False)
    context = config.tls_verify("TLS_TEST")
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    monkeypatch.setenv("TLS_TEST_CA_FILE", certifi.where())
    assert config.tls_verify("TLS_TEST").get_ca_certs()
    monkeypatch.setenv("TLS_TEST_CA_FILE", str(tmp_path / "no-ca"))
    with pytest.raises(config.SecurityConfigurationError):
        config.tls_verify("TLS_TEST")
    monkeypatch.delenv("TLS_TEST_CA_FILE")
    monkeypatch.setenv("TLS_TEST_VERIFY_SSL", "false")
    monkeypatch.setenv("CLOUDSENTINEL_ALLOW_INSECURE_WAZUH", "true")
    monkeypatch.setenv("CLOUDSENTINEL_PROFILE", "production")
    with pytest.raises(config.SecurityConfigurationError):
        config.tls_verify("TLS_TEST")
    monkeypatch.setenv("CLOUDSENTINEL_PROFILE", "lab")
    assert config.tls_verify("TLS_TEST") is False


def test_cors_restricts_origins(monkeypatch):
    monkeypatch.setenv("CLOUDSENTINEL_PROFILE", "production")
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "*")
    with pytest.raises(config.SecurityConfigurationError):
        create_app()
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "https://dashboard.example.invalid")
    client = TestClient(create_app())
    assert client.get("/", headers={"Origin": "https://unknown.example.invalid"}).headers.get(
        "access-control-allow-origin"
    ) is None
    assert client.get("/", headers={"Origin": "https://dashboard.example.invalid"}).headers[
        "access-control-allow-origin"
    ] == "https://dashboard.example.invalid"


@pytest.mark.parametrize("kind", ["manager", "indexer"])
def test_upstream_certificate_failure_never_retries_insecurely(monkeypatch, kind):
    import asyncio
    from app.services import indexer_client, wazuh_client

    prefix = "WAZUH_API" if kind == "manager" else "WAZUH_INDEXER"
    monkeypatch.setenv(prefix + "_URL", "https://wazuh.example.invalid")
    monkeypatch.setenv(prefix + "_USER", "synthetic-user")
    monkeypatch.setenv(prefix + "_PASSWORD", PASSPHRASE)
    monkeypatch.setenv(prefix + "_VERIFY_SSL", "true")
    monkeypatch.delenv(prefix + "_CA_FILE", raising=False)
    attempts = []
    real_client = httpx.AsyncClient

    def handler(request):
        attempts.append(request.url.scheme)
        raise httpx.ConnectError("synthetic certificate verification failure")

    def client_factory(**kwargs):
        assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
        assert kwargs["verify"].check_hostname and kwargs["trust_env"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client_factory)

    async def exercise():
        client = wazuh_client.WazuhClient() if kind == "manager" else indexer_client.IndexerClient()
        try:
            with pytest.raises(httpx.ConnectError):
                if kind == "manager":
                    await client.get_manager_status()
                else:
                    await client.get_alerts()
        finally:
            await client.close()

    asyncio.run(exercise())
    assert attempts == ["https"]


def test_observer_receives_only_summary_and_sql_filter_is_validated(secured, monkeypatch):
    from app.api import detections

    admin = sign_in(secured)
    add_user(secured, "observer", "summary-user", admin)
    viewer = sign_in(secured, "summary-user")
    monkeypatch.setattr(detections, "list_detections", lambda **kwargs: {
        "total": 1, "items": [{"id": 1, "rule_id": "rule", "username": "hidden",
                               "fingerprint": "hidden", "message": "hidden"}],
    })
    assert secured.get("/api/detections/", headers=viewer).json()["items"] == [
        {"id": 1, "rule_id": "rule"},
    ]
    assert secured.get("/api/detections/", headers=viewer, params={
        "status": "' OR 1=1",
    }).status_code == 422


def seed_retention():
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with database.get_connection() as c:
        c.executemany("""
            INSERT INTO pending_correlation_events
            (source_event_id, agent_id, username, event_timestamp, payload_json, status, consumed_at)
            VALUES (?, 'test-agent', 'test-user', ?, '{"test":1}', ?, ?)
        """, [("active", old, "pending", None), ("done", old, "consumed", old)])
        c.execute("INSERT INTO security_audit(at, request_id, event, status) VALUES (1,'seed','old',200)")
        c.execute("INSERT INTO security_sessions SELECT 'expired', id, 0 FROM security_users")
    database.claim_ingestion_event("done", old)
    database.complete_ingestion_event("done", old)
    return old


def test_retention_dry_run_and_preserves_identity(secured, monkeypatch):
    admin = sign_in(secured)
    marker = seed_retention()
    path = "/api/retention"
    result = secured.post(path, headers=admin, json={}).json()
    assert result["counts"] == {"consumed_payloads": 1, "audit": 1, "expired_sessions": 1}
    assert secured.post(path, headers=admin, json={"dry_run": False}).status_code == 403
    monkeypatch.setenv("CLOUDSENTINEL_RETENTION_APPLY", "true")
    assert secured.post(path, headers=admin, json={"dry_run": False}).json()["counts"] == result["counts"]
    with database.get_connection() as c:
        assert [tuple(row) for row in c.execute(
            "SELECT source_event_id,payload_json FROM pending_correlation_events ORDER BY source_event_id"
        )] == [("active", '{"test":1}'), ("done", "{}")]
        assert not c.execute("PRAGMA foreign_key_check").fetchall()
    assert database.claim_ingestion_event("done", marker)["reason"] == "already_processed"


def test_retention_atomic_after_failed_audit(secured, monkeypatch):
    admin = sign_in(secured)
    seed_retention()
    monkeypatch.setenv("CLOUDSENTINEL_RETENTION_APPLY", "true")
    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("storage fault")
    monkeypatch.setattr(accounts, "audit_row", fail)
    assert secured.post("/api/retention", headers=admin, json={"dry_run": False}).status_code == 503
    with database.get_connection() as c:
        assert c.execute("SELECT payload_json FROM pending_correlation_events WHERE source_event_id='done'").fetchone()[0] != "{}"


def test_migration_v2_preserves_active_scan_and_no_implicit_upgrade(secured):
    now = datetime.now(timezone.utc)
    scan = open_scan(now, 300)
    with database.get_connection() as c:
        c.execute("DROP TABLE security_sessions")
        c.execute("DROP TABLE security_audit")
        c.execute("DROP TABLE security_users")
        c.execute("PRAGMA user_version = 2")
    database.initialize_database()
    with database.get_connection() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 2
    for _ in range(2):
        security_schema.migrate_security_schema(database.DATABASE_PATH)
    assert open_scan(now, 300) == scan
    with database.get_connection() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 3
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []


def test_migration_failure_rolls_back_new_tables(tmp_path):
    target = tmp_path / "bad-v2.db"
    with closing(sqlite3.connect(target)) as c, c:
        for name in ("detections", "detection_events", "pending_correlation_events",
                     "ingestion_events", "ingestion_checkpoint", "wazuh_ingestion_scan",
                     "wazuh_event_identity", "security_audit"):
            c.execute(f"CREATE TABLE {name}(id INT)")
        c.execute("PRAGMA user_version = 2")
    with pytest.raises(sqlite3.OperationalError):
        security_schema.migrate_security_schema(target)
    with closing(sqlite3.connect(target)) as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 2
        assert c.execute("SELECT name FROM sqlite_schema WHERE name = 'security_users'").fetchone() is None
