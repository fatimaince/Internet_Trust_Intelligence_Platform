"""Reputation veri toplama: bir hedef için tüm kaynakları sorgular ve
sonucu ekibin ortak JSON standardında (schema_version 1.0) döndürür.

Bu aşamada yalnızca veri toplanır: normalized_data ve analysis_result null kalır.
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, wait
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Mapping, Optional, Union

from common.envelope import (CollectionEnvelope, empty_raw_data, new_uuid,
                             save_record)

from .providers import (AbuseIPDBProvider, BaseProvider, NotApplicable,
                        OpenPhishProvider, OTXProvider, ProviderError,
                        ProviderResult, URLhausProvider, VirusTotalProvider)
from .providers.base import TIMED_OUT, lookup_deadline
from .raw_data import ReputationRawData
from .evidence.builder import build_evidence_context
from .evidence.models import ReputationEvidenceContext
from .targets import InvalidTarget, Target, parse_target

log = logging.getLogger(__name__)

MODULE_NAME = "reputation"

# Bütün kaynaklar için toplam süre. Yetişemeyen kaynak olmadan devam edilir.
COLLECTION_SECONDS = 60

# Kaynak adı -> (.env değişkeni, sınıf)
PROVIDERS: dict[str, tuple[Optional[str], type[BaseProvider]]] = {
    "urlhaus": ("URLHAUS_AUTH_KEY", URLhausProvider),
    "virustotal": ("VIRUSTOTAL_API_KEY", VirusTotalProvider),
    "alienvault_otx": ("OTX_API_KEY", OTXProvider),
    "abuseipdb": ("ABUSEIPDB_API_KEY", AbuseIPDBProvider),
    "openphish": (None, OpenPhishProvider),
}


def _provider_keys() -> dict[str, str]:
    """Anahtarları ortak ayarlardan okur: ortam değişkeni, yoksa backend/.env."""
    from app.core.config import get_settings

    settings = get_settings()
    return {env_key: getattr(settings, env_key.lower())
            for env_key, _ in PROVIDERS.values() if env_key}


@lru_cache(maxsize=1)
def _shared_providers(
    keys: tuple[tuple[str, str], ...], registry: tuple,
) -> tuple[BaseProvider, ...]:
    """Kota beklemesi ve OpenPhish önbelleği analizler arasında korunmalı.
    Anahtarlar veya kaynak listesi değişirse yeniden oluşturulur."""
    return tuple(build_providers(env=dict(keys)))


def build_providers(only: Optional[Iterable[str]] = None,
                    env: Optional[Mapping[str, str]] = None) -> list[BaseProvider]:
    names = list(only) if only else list(PROVIDERS)
    unknown = [n for n in names if n not in PROVIDERS]
    if unknown:
        raise ValueError(f"bilinmeyen kaynak: {', '.join(unknown)} (seçenekler: {', '.join(PROVIDERS)})")
    if env is None:
        env = _provider_keys()
        if not only:
            return list(_shared_providers(tuple(env.items()), tuple(PROVIDERS.items())))
    providers = []
    for name in names:
        env_key, cls = PROVIDERS[name]
        providers.append(cls(api_key=env.get(env_key, "")) if env_key else cls())
    return providers


def _merge(results: list[ProviderResult]) -> dict:
    def uniq(lists):
        seen, out = set(), []
        for lst in lists:
            for x in lst:
                if x not in seen:
                    seen.add(x)
                    out.append(x)
        return out

    raw = ReputationRawData(
        indicators=[r.indicator() for r in results],
        blacklist_matches=uniq(r.blacklist_matches for r in results),
        phishing_indicators=uniq(r.phishing_indicators for r in results),
        malware_indicators=uniq(r.malware_indicators for r in results),
    )
    return raw.model_dump()


def _lookup(provider: BaseProvider, target: Target, deadline: float) -> ProviderResult:
    """Her kaynak kendi iş parçacığında çalışır; süre sınırı oraya taşınır."""
    token = lookup_deadline.set(deadline)
    try:
        return provider.lookup(target)
    finally:
        lookup_deadline.reset(token)


def _collect_once(
    target_value: str,
    assessment_id: str,
    providers: list[BaseProvider],
) -> tuple[dict, list[ProviderResult]]:
    """
    Sağlayıcıları tek bir toplama işlemi içerisinde aynı anda sorgular.
    Sonuçlar, yanıt sırasından bağımsız olarak kaynak sırasındadır.

    Ortak JSON kaydını ve orijinal sağlayıcı sonuçlarını
    birlikte döndürerek kaynak ilişkilerini korur.
    """

    try:
        target = parse_target(target_value)

    except InvalidTarget as exc:
        record = CollectionEnvelope(
            assessment_id=assessment_id,
            module=MODULE_NAME,
            target=target_value.strip() or "(boş)",
            sources=[],
            collection_status="failed",
            raw_data=empty_raw_data(MODULE_NAME),
            error=f"geçersiz hedef: {exc}",
        ).model_dump()

        return record, []

    results: list[ProviderResult] = []
    errors: list[str] = []

    # Hedef türünü desteklemeyen sağlayıcıları atla.
    applicable = [p for p in providers if p.supports(target)]
    deadline = time.monotonic() + COLLECTION_SECONDS
    pool = ThreadPoolExecutor(max_workers=max(1, len(applicable)),
                              thread_name_prefix="reputation")
    try:
        futures = [
            pool.submit(_lookup, p, target, deadline) if p.configured else None
            for p in applicable
        ]
        finished, _ = wait([f for f in futures if f is not None],
                           timeout=max(0, deadline - time.monotonic()))
    finally:
        # Süresi dolan isteği bekleme.
        pool.shutdown(wait=False, cancel_futures=True)

    for p, future in zip(applicable, futures, strict=True):

        if future is None:
            errors.append(
                f"{p.name}: API anahtarı tanımlı değil"
            )
            continue

        if future not in finished:
            errors.append(f"{p.name}: {TIMED_OUT}")
            log.warning("Reputation provider lookup timed out")
            continue

        try:
            result = future.result()
            results.append(result)

            log.info("Reputation provider lookup completed")

        except NotApplicable:
            continue

        except ProviderError as exc:
            errors.append(f"{p.name}: {exc}")

            log.warning("Reputation provider lookup failed")

        except Exception as exc:
            # Bir sağlayıcının hatası tüm toplamayı durdurmamalı.
            errors.append(
                f"{p.name}: beklenmeyen hata "
                f"({exc.__class__.__name__})"
            )

            log.error("Unexpected reputation provider failure")

    if results and not errors:
        status = "success"
    elif results:
        status = "partial"
    else:
        status = "failed"

    record = CollectionEnvelope(
        assessment_id=assessment_id,
        module=MODULE_NAME,
        target=target.original,
        sources=[r.provider for r in results],
        collection_status=status,
        raw_data=_merge(results),
        error="; ".join(errors) or None,
    ).model_dump()

    return record, results


def collect(
    target_value: str,
    assessment_id: str,
    providers: list[BaseProvider],
) -> dict:
    """
    Tek hedef için ortak JSON standardına uygun kayıt üretir.

    Mevcut Collector arayüzüyle geriye dönük
    uyumluluğu korur.
    """

    record, _ = _collect_once(
        target_value,
        assessment_id,
        providers,
    )

    return record


def collect_with_evidence(
    target_value: str,
    assessment_id: str,
    providers: list[BaseProvider],
) -> tuple[dict, ReputationEvidenceContext]:
    """
    Ortak JSON kaydını ve sağlayıcı kaynak ilişkilerini
    içeren kanıt bağlamını birlikte oluşturur.

    Sağlayıcıları yeniden sorgulamaz.
    Ortak JSON sözleşmesini değiştirmez.
    """

    record, results = _collect_once(
        target_value,
        assessment_id,
        providers,
    )

    # Kesinleşmiş kimlik ve toplama zamanını koru.
    envelope = CollectionEnvelope.model_validate(record)

    # Orijinal sağlayıcı sonuçlarından kanıt oluştur.
    evidence_context = build_evidence_context(
        envelope,
        results,
    )

    return record, evidence_context


def save_json(
    record: dict,
    folder: Union[str, Path] = "data/reputation",
) -> Path:
    """Kaydı ortak standarda göre doğrulayıp JSON olarak yazar."""

    return save_record(record, folder)


__all__ = [
    "PROVIDERS",
    "build_providers",
    "collect",
    "collect_with_evidence",
    "save_json",
    "new_uuid",
]
