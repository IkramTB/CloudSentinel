import ssl
from unittest.mock import MagicMock

from app.services import soar


def test_tls_contract(monkeypatch):
    transport = MagicMock()
    audit = MagicMock()
    monkeypatch.setattr(soar.smtplib, "SMTP_SSL", transport)
    monkeypatch.setattr(soar.accounts, "audit", audit)
    for key, value in dict(SOAR_EMAIL="1", SMTP_HOST="localhost", SMTP_PORT="465",
                           SMTP_FROM="soc@example.invalid", SMTP_ADMIN="admin@example.invalid",
                           SMTP_USER="").items():
        monkeypatch.setenv(key, value)
    soar.notify([("test-case", "high")], {"id": 7}, "test")
    context = transport.call_args.kwargs["context"]
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    send = transport.return_value.__enter__.return_value.send_message
    send.assert_called_once()
    assert "test-case" in send.call_args.args[0].get_content()
    audit.assert_called_once_with("soar.email", 200, "test", 7, best_effort=True)
