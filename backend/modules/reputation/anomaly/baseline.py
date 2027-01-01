"""Reputation geçmiş referans kayıtlarının seçilmesi."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from uuid import UUID

from .config import AnomalyConfig
from .snapshot import ReputationSnapshot


def get_common_providers(
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
) -> set[str]:
    """
    Her iki kayıtta da bilinen karar veren
    ortak veri kaynaklarını döndürür.
    """

    if (
        current.entity != previous.entity
        or current.target_type != previous.target_type
        or current.scope_version != previous.scope_version
    ):
        return set()

    if (
        current.collection_status == "failed"
        or previous.collection_status == "failed"
    ):
        return set()

    current_providers = {
        provider
        for provider, verdict in current.provider_verdicts.items()
        if verdict != "unknown"
    }

    previous_providers = {
        provider
        for provider, verdict in previous.provider_verdicts.items()
        if verdict != "unknown"
    }

    return current_providers & previous_providers


def _is_valid_baseline(
    current: ReputationSnapshot,
    previous: ReputationSnapshot,
    config: AnomalyConfig,
) -> bool:
    """
    Geçmiş kaydın referans olarak kullanılabilirliğini
    kontrol eder.
    """

    if current.scope_version != previous.scope_version:
        return False

    # Aynı kayıt kendisiyle karşılaştırılamaz.
    if current.collection_id == previous.collection_id:
        return False

    # Farklı hedefler karşılaştırılamaz.
    if current.entity != previous.entity:
        return False

    # Domain, URL ve IP türlerini ayrı değerlendir.
    if current.target_type != previous.target_type:
        return False

    # Başarısız veri toplama kayıtlarını ele.
    if previous.collection_status == "failed":
        return False

    # İki kayıt arasındaki zaman farkını hesapla.
    elapsed = current.observed_at - previous.observed_at

    # Aynı tarihli veya gelecekteki kayıtları ele.
    if elapsed <= timedelta(0):
        return False

    # İzin verilen maksimum geçmiş kayıt yaşı.
    max_age = timedelta(
        days=config.max_baseline_age_days
    )

    if elapsed > max_age:
        return False

    return True


def select_baselines(
    current: ReputationSnapshot,
    history: Iterable[ReputationSnapshot],
    config: AnomalyConfig | None = None,
) -> list[ReputationSnapshot]:
    """
    Güncel Reputation kaydı için uygun geçmiş kayıtları seçer.

    - Geçersiz kayıtları filtreler.
    - Tekrarlanan kayıtları kaldırır.
    - Kayıtları yeniden eskiye doğru sıralar.
    - Yapılandırılmış geçmiş kayıt limitini uygular.

    Orijinal geçmiş veri listesini değiştirmez.
    """

    if config is None:
        config = AnomalyConfig()

    # Güncel veri toplama başarısızsa karşılaştırma yapılmaz.
    if current.collection_status == "failed":
        return []

    # Uygun geçmiş kayıtları filtrele.
    valid_snapshots = [
        previous
        for previous in history
        if _is_valid_baseline(
            current,
            previous,
            config,
        )
    ]

    # Yeniden eskiye doğru sırala.
    # Aynı tarihli kayıtlar için collection_id kullanılır.
    valid_snapshots.sort(
        key=lambda snapshot: (
            snapshot.observed_at,
            snapshot.collection_id,
        ),
        reverse=True,
    )

    # Tekrarlanan collection_id değerlerini kaldır.
    unique_snapshots: list[ReputationSnapshot] = []

    seen_ids: set[UUID] = set()

    for snapshot in valid_snapshots:

        if snapshot.collection_id in seen_ids:
            continue

        seen_ids.add(snapshot.collection_id)

        unique_snapshots.append(snapshot)

        # Yeterli sayıda referans kaydı seçildiyse dur.
        if len(unique_snapshots) >= config.history_limit:
            break

    return unique_snapshots