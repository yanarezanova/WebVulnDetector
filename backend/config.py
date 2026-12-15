"""Configuration module"""
import os

from sqlalchemy.engine import URL, make_url
from dotenv import load_dotenv

# Загружаем переменные из backend/.env
BASE_DIR = os.path.dirname(__file__)
ENV_PATH = os.path.join(BASE_DIR, ".env")
if os.getenv("ENVIRONMENT") != "production":
    load_dotenv(ENV_PATH)

DATABASE_URL = os.getenv("DATABASE_URL") or URL.create(
    "postgresql",
    username="admin",
    password=os.getenv("WEBVULN_DB_PASSWORD"),
    host=os.getenv("WEBVULN_DB_HOST", "localhost"),
    port=5432,
    database="webvuln",
)
if db_ca := os.getenv("WEBVULN_DB_CA"):
    DATABASE_URL = make_url(DATABASE_URL).update_query_dict({
        "sslmode": "verify-full",
        "sslrootcert": db_ca,
    })

WAZUH_MANAGER = os.getenv("WAZUH_MANAGER", "localhost")
WAZUH_PORT = int(os.getenv("WAZUH_PORT", 1514))
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
DEBUG = os.getenv("DEBUG", "False") == "True"
REQUIRE_HTTPS = os.getenv("WEBVULN_REQUIRE_HTTPS") == "1"
