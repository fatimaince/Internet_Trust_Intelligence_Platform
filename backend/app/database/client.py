"""Supabase istemcisi. Anahtarlar yalnızca ortam değişkenlerinden okunur."""
from functools import lru_cache

from app.core.config import get_settings


class DatabaseNotConfiguredError(RuntimeError):
    """SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY tanımlı değil."""


@lru_cache
def get_supabase():
    settings = get_settings()
    if not settings.supabase_configured:
        raise DatabaseNotConfiguredError(
            "SUPABASE_URL ve SUPABASE_SERVICE_ROLE_KEY backend/.env içinde tanımlı olmalı."
        )
    from supabase import create_client  # geç import: yapılandırma yoksa paket gerekmesin

    return create_client(settings.supabase_url, settings.supabase_service_role_key)
