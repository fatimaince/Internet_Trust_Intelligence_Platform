
"""Supabase istemcisi. Anahtarlar yalnızca ortam değişkenlerinden okunur."""
from functools import lru_cache

import httpx

from app.core.config import get_settings


class DatabaseNotConfiguredError(RuntimeError):
    """SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY tanımlı değil."""


@lru_cache
def get_supabase():
    settings = get_settings()

    if not settings.supabase_configured:
        raise DatabaseNotConfiguredError(
            "SUPABASE_URL ve SUPABASE_SERVICE_ROLE_KEY "
            "backend/.env içinde tanımlı olmalı."
        )

    from supabase import create_client
    from supabase.lib.client_options import SyncClientOptions

    # PostgREST varsayılanındaki HTTP/2 kullanımını kapat.
    http_client = httpx.Client(
        http2=False,
        timeout=120.0,
        follow_redirects=True,
    )

    options = SyncClientOptions(httpx_client=http_client)

    return create_client(
        settings.supabase_url,
        settings.supabase_service_role_key,
        options=options,
    )
