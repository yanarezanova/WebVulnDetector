"""Configuration module"""
import os
from dotenv import load_dotenv

# Загружаем переменные из backend/.env
BASE_DIR = os.path.dirname(__file__)
ENV_PATH = os.path.join(BASE_DIR, ".env")
load_dotenv(ENV_PATH)

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://admin:admin123@localhost:5432/webvuln")
WAZUH_MANAGER = os.getenv("WAZUH_MANAGER", "localhost")
WAZUH_PORT = int(os.getenv("WAZUH_PORT", 1514))
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
DEBUG = os.getenv("DEBUG", "False") == "True"
