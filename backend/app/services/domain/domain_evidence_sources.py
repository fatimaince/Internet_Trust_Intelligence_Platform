
"""Domain kanıt kaynaklarının veritabanı kaydını yönetir."""

from __future__ import annotations

from typing import Any

from app.database.repositories import EvidenceSourceRepository
from modules.domain.evidence.sources import (
    SOURCE_DEFINITIONS,
    validate_source_configuration,
)


class DomainSourceRegistrationError(RuntimeError):
    """Domain kanıt kaynakları kaydedilemediğinde yükseltilir."""


def ensure_domain_sources(client: Any) -> dict[str, str]:
    """Domain kaynaklarını kaydeder ve kaynak kodu-ID eşlemesini döndürür."""

    try:
        validate_source_configuration()
        repository = EvidenceSourceRepository(client)
        source_ids: dict[str, str] = {}

        for definition in SOURCE_DEFINITIONS:
            row = repository.register(
                code=definition.code,
                name=definition.name,
                description=definition.description,
            )

            if not isinstance(row, dict):
                raise DomainSourceRegistrationError(
                    f"Kaynak kaydı geçersiz: {definition.code}"
                )

            source_id = row.get("id")

            if not isinstance(source_id, str) or not source_id.strip():
                raise DomainSourceRegistrationError(
                    f"Kaynak kimliği alınamadı: {definition.code}"
                )

            source_ids[definition.code] = source_id

        expected_codes = {
            definition.code for definition in SOURCE_DEFINITIONS
        }

        if set(source_ids) != expected_codes:
            raise DomainSourceRegistrationError(
                "Tüm Domain kanıt kaynakları kaydedilemedi."
            )

        return source_ids

    except DomainSourceRegistrationError:
        raise
    except Exception as exc:
        raise DomainSourceRegistrationError(
            "Domain kanıt kaynakları kaydedilemedi."
        ) from exc


__all__ = [
    "DomainSourceRegistrationError",
    "ensure_domain_sources",
]
