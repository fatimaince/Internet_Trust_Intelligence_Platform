"""Reputation veri toplama: bir hedef için tüm kaynakları sorgular ve
sonucu ekibin ortak JSON standardında (schema_version 1.0) döndürür.

Bu aşamada yalnızca veri toplanır: normalized_data ve analysis_result null kalır.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Iterable, Optional, Union

from common.envelope import (CollectionEnvelope, empty_raw_data, new_uuid,
                             save_record)

from .providers import (AbuseIPDBProvider, BaseProvider, NotApplicable,
                        OpenPhishProvider, OTXProvider, ProviderError,
                        ProviderResult, URLhausProvider, VirusTotalProvider)
from .raw_data import ReputationRawData
from .targets import InvalidTarget, parse_target

log = logging.getLogger(__name__)

MODULE_NAME = "reputation"

# Kaynak adı -> (.env değişkeni, sınıf)
PROVIDERS: dict[str, tuple[Optional[str], type[BaseProvider]]] = {
    "urlhaus": ("URLHAUS_AUTH_KEY", URLhausProvider),
    "virustotal": ("VIRUSTOTAL_API_KEY", VirusTotalProvider),
    "alienvault_otx": ("OTX_API_KEY", OTXProvider),
    "abuseipdb": ("ABUSEIPDB_API_KEY", AbuseIPDBProvider),
    "openphish": (None, OpenPhishProvider),
}


def build_providers(only: Optional[Iterable[str]] = None, env=os.environ) -> list[BaseProvider]:
    names = list(only) if only else list(PROVIDERS)
    unknown = [n for n in names if n not in PROVIDERS]
    if unknown:
        raise ValueError(f"bilinmeyen kaynak: {', '.join(unknown)} (seçenekler: {', '.join(PROVIDERS)})")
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


def collect(target_value: str, assessment_id: str, providers: list[BaseProvider]) -> dict:
    """Tek hedef için ortak standarda uygun kayıt (dict) üretir."""
    try:
        target = parse_target(target_value)
    except InvalidTarget as exc:
        return CollectionEnvelope(
            assessment_id=assessment_id, module=MODULE_NAME,
            target=target_value.strip() or "(boş)", sources=[],
            collection_status="failed", raw_data=empty_raw_data(MODULE_NAME),
            error=f"geçersiz hedef: {exc}",
        ).model_dump()

    results: list[ProviderResult] = []
    errors: list[str] = []
    for p in providers:
        if not p.supports(target):
            continue

        if not p.configured:
            errors.append(f"{p.name}: API anahtarı tanımlı değil")
            continue
        try:
            results.append(p.lookup(target))
            log.info("%s -> %s: %s", target.original, p.name, results[-1].verdict)
        except NotApplicable:
            continue                                   # örn. AbuseIPDB + domain
        except ProviderError as exc:
            errors.append(f"{p.name}: {exc}")
            log.warning("%s -> %s: %s", target.original, p.name, exc)
        except Exception as exc:                       # beklenmeyen hata tüm toplamayı durdurmasın
            errors.append(f"{p.name}: beklenmeyen hata ({exc.__class__.__name__})")
            log.exception("%s -> %s", target.original, p.name)

    if results and not errors:
        status = "success"
    elif results:
        status = "partial"
    else:
        status = "failed"

    return CollectionEnvelope(
        assessment_id=assessment_id,
        module=MODULE_NAME,
        target=target.original,
        sources=[r.provider for r in results],
        collection_status=status,
        raw_data=_merge(results),
        error="; ".join(errors) or None,
    ).model_dump()


def save_json(record: dict, folder: Union[str, Path] = "data/reputation") -> Path:
    """Kaydı ortak standarda göre doğrulayıp <folder>/<collection_id>.json olarak yazar."""
    return save_record(record, folder)


__all__ = ["PROVIDERS", "build_providers", "collect", "save_json", "new_uuid"]
