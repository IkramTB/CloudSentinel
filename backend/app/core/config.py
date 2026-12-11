"""Chargement des paramètres et politique de confiance des clients Wazuh."""

import logging
import os
from pathlib import Path
import ssl
from urllib.parse import urlsplit

from dotenv import load_dotenv

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_FILE)


class SecurityConfigurationError(RuntimeError):
    """Paramètre de sécurité absent ou invalide."""


def flag(name: str, default: bool = False) -> bool:
    value = os.getenv(name, str(default)).lower()
    if value not in {"true", "false"}:
        raise SecurityConfigurationError(f"Valeur booléenne invalide : {name}.")
    return value == "true"


def bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise SecurityConfigurationError(f"Paramètre entier invalide : {name}.") from None
    if not minimum <= value <= maximum:
        raise SecurityConfigurationError(f"Paramètre hors limites : {name}.")
    return value


def profile() -> str:
    value = os.getenv("CLOUDSENTINEL_PROFILE", "production").lower()
    if value not in {"production", "development", "lab"}:
        raise SecurityConfigurationError("Profil CloudSentinel inconnu.")
    return value


def _origin(url: str, schemes: set[str]) -> bool:
    try:
        parsed = urlsplit(url)
        parsed.port
    except ValueError:
        return False
    return (parsed.scheme in schemes and bool(parsed.hostname)
            and parsed.username is None and not parsed.path
            and not parsed.query and not parsed.fragment
            and not any(c.isspace() for c in url))


def cors_origins() -> list[str]:
    origins = [v.strip() for v in os.getenv("CLOUDSENTINEL_CORS_ORIGINS", "").split(",") if v.strip()]
    if any(not _origin(origin, {"https"} if profile() == "production" else {"http", "https"})
           or "*" in origin for origin in origins):
        raise SecurityConfigurationError("Origine CORS invalide.")
    return origins


def tls_verify(prefix: str) -> ssl.SSLContext | bool:
    verify = flag(prefix + "_VERIFY_SSL", True)
    ca_file = os.getenv(prefix + "_CA_FILE")
    if not verify:
        permitted = profile() == "lab" and flag("CLOUDSENTINEL_ALLOW_INSECURE_WAZUH")
        if not permitted or ca_file:
            raise SecurityConfigurationError("Exception TLS Wazuh non autorisée.")
        logging.getLogger(__name__).warning("TLS Wazuh : exception de laboratoire active.")
        return False
    try:
        return ssl.create_default_context(cafile=ca_file or None)
    except (OSError, ValueError):
        raise SecurityConfigurationError("Autorité de certification Wazuh illisible ou invalide.") from None


def wazuh_endpoint(prefix: str) -> tuple[str, tuple[str, str], ssl.SSLContext | bool]:
    url = os.getenv(prefix + "_URL", "").rstrip("/")
    user = os.getenv(prefix + "_USER", "")
    password = os.getenv(prefix + "_PASSWORD", "")
    if not _origin(url, {"https"}) or not user or not password:
        raise SecurityConfigurationError("Configuration HTTPS Wazuh incomplète ou invalide.")
    return url, (user, password), tls_verify(prefix)
