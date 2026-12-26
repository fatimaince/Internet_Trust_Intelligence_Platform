"""Ortak bağımlılıklar: ayarlar, authentication, veritabanı ve toplayıcı."""
import secrets
from functools import lru_cache
from typing import Optional

from fastapi import Depends, Security
from fastapi.security import APIKeyHeader

from app.api.errors import api_error
from app.core.config import Settings, get_settings
from app.database.client import DatabaseNotConfiguredError, get_supabase

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False,
                              description="Servisler arası erişim anahtarı (backend/.env içindeki API_KEY).")


def get_app_settings() -> Settings:
    return get_settings()


def require_api_key(provided: Optional[str] = Security(api_key_header),
                    settings: Settings = Depends(get_app_settings)) -> None:
    """Başarısız kapalı (fail-closed): API_KEY tanımlı değilse hiçbir istek kabul edilmez. Sabit zamanlı karşılaştırma."""
    if not settings.api_key:
        raise api_error(503, "authentication_not_configured",
                        "Sunucuda API_KEY tanımlı değil; yönetici backend/.env dosyasını yapılandırmalı.")
    if not provided:
        raise api_error(401, "missing_api_key", "X-API-Key başlığı gerekli.", headers={"WWW-Authenticate": "ApiKey"})
    if not secrets.compare_digest(provided.encode("utf-8"), settings.api_key.encode("utf-8")):
        raise api_error(401, "invalid_api_key", "Geçersiz API anahtarı.", headers={"WWW-Authenticate": "ApiKey"})


def get_db():
    try:
        return get_supabase()
    except DatabaseNotConfiguredError:
        raise api_error(503, "database_not_configured", "Veritabanı yapılandırılmamış (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY).")


@lru_cache
def _shared_collector():
    from modules.infrastructure.collectors.service import build_collector
    return build_collector(get_settings())     # DNS/ASN önbelleği istekler arasında paylaşılır


def get_collector():
    return _shared_collector()
