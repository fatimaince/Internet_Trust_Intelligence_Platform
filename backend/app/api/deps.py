
"""Ortak bağımlılıklar: ayarlar, kimlik doğrulama, veritabanı ve toplayıcılar."""

import secrets
from functools import lru_cache
from typing import Optional

from fastapi import Depends, Security
from fastapi.security import APIKeyHeader

from app.api.errors import api_error
from app.core.config import Settings, get_settings
from app.database.client import DatabaseNotConfiguredError, get_supabase


api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Servisler arası erişim anahtarı (backend/.env içindeki API_KEY).",
)


def get_app_settings() -> Settings:
    """Uygulama ayarlarını döndürür."""

    return get_settings()


def require_api_key(
    provided: Optional[str] = Security(api_key_header),
    settings: Settings = Depends(get_app_settings),
) -> None:
    """API anahtarını güvenli biçimde doğrular."""

    if not settings.api_key:
        raise api_error(
            503,
            "authentication_not_configured",
            "Sunucuda API_KEY tanımlı değil.",
        )

    if not provided:
        raise api_error(
            401,
            "missing_api_key",
            "X-API-Key başlığı gerekli.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not secrets.compare_digest(
        provided.encode("utf-8"),
        settings.api_key.encode("utf-8"),
    ):
        raise api_error(
            401,
            "invalid_api_key",
            "Geçersiz API anahtarı.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def get_db():
    """Supabase bağlantısını döndürür."""

    try:
        return get_supabase()
    except DatabaseNotConfiguredError as exc:
        raise api_error(
            503,
            "database_not_configured",
            "Veritabanı yapılandırılmamış.",
        ) from exc


@lru_cache(maxsize=1)
def _shared_collector():
    """Infrastructure veri toplayıcısını süreç boyunca paylaşır."""

    from modules.infrastructure.collectors.service import build_collector

    return build_collector(get_settings())


def get_collector():
    """Infrastructure veri toplayıcısı bağımlılığını döndürür."""

    return _shared_collector()


@lru_cache(maxsize=1)
def _shared_domain_collector():
    """Domain veri toplayıcısını süreç boyunca paylaşır."""

    from modules.domain.collector import DomainCollector

    return DomainCollector()


def get_domain_collector():
    """Domain veri toplayıcısı bağımlılığını döndürür."""

    return _shared_domain_collector()
