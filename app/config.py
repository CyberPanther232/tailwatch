from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Web
    secret_key: str = ""  # signs the session cookie; random per-start if unset
    base_url: str = ""  # external URL, e.g. https://audit.example.ts.net (used for the OIDC redirect URI)
    cookie_secure: bool = True  # set false only for plain-http local development
    session_max_age: int = 8 * 3600

    # Storage
    database_url: str = "sqlite:///./data/tsaudit.db"

    # Ingestion: the directory tsrecorder writes to (its --dst)
    recordings_dir: str = "./recordings"
    scan_interval: float = 10.0
    ingest_enabled: bool = True

    # Names for destination nodes (recordings only carry a node ID)
    node_names: str = ""  # manual list: nodeid=name,nodeid=name
    ts_oauth_client_id: str = ""  # OAuth client with read access to devices
    ts_oauth_client_secret: str = ""
    ts_api_tailnet: str = "-"  # "-" = the tailnet that owns the credential

    # Local accounts
    local_auth_enabled: bool = True
    admin_username: str = "admin"
    admin_password: str = ""  # creates the admin account on first start

    # OIDC (enabled when issuer + client id are set)
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_provider_name: str = "SSO"
    oidc_allowed_emails: str = ""  # comma separated
    oidc_allowed_domains: str = ""  # comma separated

    # Wazuh forwarding
    wazuh_log_path: str = "./data/wazuh/tailscale-ssh.json"  # empty disables the file output
    wazuh_syslog_host: str = ""  # empty disables syslog output
    wazuh_syslog_port: int = 514
    wazuh_syslog_protocol: str = "udp"  # udp | tcp

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @staticmethod
    def _csv(value: str) -> List[str]:
        return [v.strip().lower() for v in value.split(",") if v.strip()]

    @property
    def allowed_emails(self) -> List[str]:
        return self._csv(self.oidc_allowed_emails)

    @property
    def allowed_domains(self) -> List[str]:
        return self._csv(self.oidc_allowed_domains)


@lru_cache
def get_settings() -> Settings:
    return Settings()
