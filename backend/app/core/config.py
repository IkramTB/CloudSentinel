import os
from pathlib import Path
from dotenv import load_dotenv

# Charger le fichier .env situé dans backend/
ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_FILE)

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "").rstrip("/")
WAZUH_API_USER = os.getenv("WAZUH_API_USER", "")
WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD", "")
WAZUH_API_VERIFY_SSL = (
    os.getenv("WAZUH_API_VERIFY_SSL", "false").lower() == "true"
)

if not WAZUH_API_URL or not WAZUH_API_USER or not WAZUH_API_PASSWORD:
    raise ValueError("Configuration Wazuh incomplète : vérifie backend/.env")
