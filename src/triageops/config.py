"""Application settings, loaded from environment variables or a .env file."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://triageops:triageops@localhost:5432/triageops"

    llm_api_key: str = "sk-replace-me"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_structured_method: str = "json_schema"

    wazuh_indexer_url: str = "https://localhost:9200"
    wazuh_indexer_user: str = "admin"
    wazuh_indexer_password: str = "SecretPassword"
    wazuh_indexer_verify_tls: bool = False

    abuseipdb_api_key: str = ""

    mcp_url: str = "http://localhost:8001/mcp"

    confidence_threshold: float = 0.6
    context_window_minutes: int = 15

    org_name: str = "TriageOps Lab"
    org_contact: str = "soc@example.com"


@lru_cache
def get_settings() -> Settings:
    return Settings()
