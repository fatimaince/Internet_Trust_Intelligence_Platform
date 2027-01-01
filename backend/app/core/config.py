"""Uygulama yapılandırması. Tüm gizli değerler ortam değişkenlerinden okunur."""
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    app_name: str = "Internet Trust Intelligence - Infrastructure Analysis"

    supabase_url: str = ""
    supabase_service_role_key: str = ""
    database_url: str = ""

    api_key: str = ""
    # Reputation geçmişinde URL'leri eşleştirir; ekipte aynı, API_KEY'den farklı olmalı.
    reputation_history_key: str = ""

    # Reputation sağlayıcı anahtarları; boş olan kaynak sorgulanmaz.
    urlhaus_auth_key: str = Field(default="", repr=False)
    virustotal_api_key: str = Field(default="", repr=False)
    otx_api_key: str = Field(default="", repr=False)
    abuseipdb_api_key: str = Field(default="", repr=False)

    dns_timeout_seconds: float = 5.0
    http_timeout_seconds: float = 8.0
    dns_nameservers: str = ""          # boş = sistem çözümleyicisi; "1.1.1.1,8.8.8.8" gibi
    dns_retry_attempts: int = 3
    cymru_min_interval_seconds: float = 0.05
    max_ips_per_domain: int = 100

    # API (Aşama 10)
    max_concurrent_analyses: int = 5          # bu kadar aktif (pending/running) analiz varsa yeni istek 429
    inflight_reuse_minutes: int = 5           # aynı domain için bu süre içindeki aktif analiz yeniden kullanılır
    analysis_stale_minutes: int = 15          # bu süreden eski pending/running kayıtlar 'aktif' sayılmaz (çökmüş olabilir)
    cors_origins: str = "http://localhost:5173"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def supabase_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_role_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
