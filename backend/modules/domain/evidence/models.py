
"""Domain evidence modelleri.

Domain analiz bulgularını destekleyen kanıtları standart ve izlenebilir
bir yapıda temsil eder.

Evidence generation katmanı:
- Veri toplamaz.
- Kaynak verisini değiştirmez.
- Kanıtın doğruluğunu garanti ettiğini iddia etmez.
- Kendisine verilen gözlem verilerini yapılandırır.

Python 3.11+
"""

from __future__ import annotations

import json
import math

from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


# Analyzer modülünün kullandığı severity değerleriyle uyumludur.
VALID_SEVERITIES = frozenset({
    "critical",
    "high",
    "medium",
    "low",
    "info",
})

# Domain modülündeki gerçek veri sağlayıcıları.
VALID_SOURCE_CODES = frozenset({
    "rdap",
    "dns",
    "tls",
    "certificate_transparency",
})

MAX_RAW_DEPTH = 12
MAX_RAW_ITEMS = 5000
MAX_STRING_LENGTH = 10000


class EvidenceValidationError(ValueError):
    """Evidence verisi beklenen yapıya uymadığında yükseltilir."""


def _validate_non_empty_string(
    value: Any,
    field_name: str,
    max_length: int = 500,
) -> None:
    """Zorunlu metin alanlarını doğrular."""

    if not isinstance(value, str):
        raise EvidenceValidationError(
            f"{field_name} metin olmalıdır."
        )

    if not value.strip():
        raise EvidenceValidationError(
            f"{field_name} boş olamaz."
        )

    if len(value) > max_length:
        raise EvidenceValidationError(
            f"{field_name} en fazla {max_length} karakter olabilir."
        )


def _validate_datetime(
    value: Any,
    field_name: str,
) -> None:
    """Saat dilimi içeren datetime değerlerini doğrular."""

    if not isinstance(value, datetime):
        raise EvidenceValidationError(
            f"{field_name} datetime olmalıdır."
        )

    if value.tzinfo is None or value.utcoffset() is None:
        raise EvidenceValidationError(
            f"{field_name} saat dilimi bilgisi içermelidir."
        )


def _validate_json_value(
    value: Any,
    *,
    path: str = "raw",
    depth: int = 0,
    counter: list[int] | None = None,
    ancestors: set[int] | None = None,
) -> None:
    """Ham kanıt verisinin JSON uyumlu ve güvenli olduğunu doğrular.

    Desteklenen değerler:
    - None
    - str
    - bool
    - int
    - finite float
    - list / tuple
    - string anahtarlı dict

    Döngüsel referanslar, desteklenmeyen nesneler, aşırı derinlik
    ve aşırı büyük veri yapıları reddedilir.
    """

    if counter is None:
        counter = [0]

    if ancestors is None:
        ancestors = set()

    counter[0] += 1

    if counter[0] > MAX_RAW_ITEMS:
        raise EvidenceValidationError(
            "raw alanı izin verilen öğe sayısını aşıyor."
        )

    if depth > MAX_RAW_DEPTH:
        raise EvidenceValidationError(
            f"{path}: İzin verilen iç içe geçme derinliği aşıldı."
        )

    if value is None or isinstance(value, bool):
        return

    if isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise EvidenceValidationError(
                f"{path}: Metin uzunluğu izin verilen sınırı aşıyor."
            )
        return

    if isinstance(value, int):
        return

    if isinstance(value, float):
        if not math.isfinite(value):
            raise EvidenceValidationError(
                f"{path}: NaN ve sonsuz sayılar kabul edilmez."
            )
        return

    if isinstance(value, (dict, list, tuple)):
        object_id = id(value)

        if object_id in ancestors:
            raise EvidenceValidationError(
                f"{path}: Döngüsel veri referansı bulundu."
            )

        ancestors.add(object_id)

        try:
            if isinstance(value, dict):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise EvidenceValidationError(
                            f"{path}: Dictionary anahtarları metin olmalıdır."
                        )

                    _validate_json_value(
                        item,
                        path=f"{path}.{key}",
                        depth=depth + 1,
                        counter=counter,
                        ancestors=ancestors,
                    )

            else:
                for index, item in enumerate(value):
                    _validate_json_value(
                        item,
                        path=f"{path}[{index}]",
                        depth=depth + 1,
                        counter=counter,
                        ancestors=ancestors,
                    )

        finally:
            ancestors.remove(object_id)

        return

    raise EvidenceValidationError(
        f"{path}: Desteklenmeyen veri türü: "
        f"{type(value).__name__}"
    )


@dataclass(frozen=True, slots=True)
class EvidenceDraft:
    """Domain analiz bulgusuna bağlı tek bir kanıt kaydı.

    Attributes:
        finding_code:
            Kanıtın desteklediği Analyzer bulgusunun kodu.

        source_code:
            Kanıtın elde edildiği kaynak:
            rdap, dns, tls veya certificate_transparency.

        entity:
            Kanıtın ilişkili olduğu domain, DNS kaydı veya sertifika
            gibi varlık.

        observed_at:
            Kaynak verisinin gözlemlendiği zaman.
            Kaynak tarafından ayrı bir zaman verilmemişse collector
            zaman damgası kullanılabilir.

        collected_at:
            Kanıtın analiz/evidence üretim sürecinde işlendiği zaman.

        description:
            Kanıtın insan tarafından okunabilir açıklaması.

        severity:
            Desteklenen bulgunun severity değeri.

        raw:
            Kanıtı destekleyen minimum yapılandırılmış ham veri.
    """

    finding_code: str
    source_code: str
    entity: str
    observed_at: datetime
    collected_at: datetime
    description: str
    severity: str
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Model oluşturulurken bütün alanları doğrular."""

        _validate_non_empty_string(
            self.finding_code,
            "finding_code",
            max_length=150,
        )

        _validate_non_empty_string(
            self.source_code,
            "source_code",
            max_length=100,
        )

        if self.source_code not in VALID_SOURCE_CODES:
            raise EvidenceValidationError(
                f"Desteklenmeyen Domain evidence kaynağı: "
                f"{self.source_code}"
            )

        _validate_non_empty_string(
            self.entity,
            "entity",
            max_length=500,
        )

        _validate_non_empty_string(
            self.description,
            "description",
            max_length=2000,
        )

        _validate_datetime(
            self.observed_at,
            "observed_at",
        )

        _validate_datetime(
            self.collected_at,
            "collected_at",
        )

        if self.severity not in VALID_SEVERITIES:
            raise EvidenceValidationError(
                f"Geçersiz severity değeri: {self.severity!r}"
            )

        if not isinstance(self.raw, dict):
            raise EvidenceValidationError(
                "raw bir dictionary olmalıdır."
            )

        _validate_json_value(self.raw)

        # Dışarıdan gelen sözlüğün sonradan değiştirilmesi,
        # oluşturulan evidence kaydını etkilememelidir.
        object.__setattr__(
            self,
            "raw",
            deepcopy(self.raw),
        )

    def to_dict(self) -> dict[str, Any]:
        """Evidence nesnesini JSON uyumlu sözlüğe dönüştürür."""

        return {
            "finding_code": self.finding_code,
            "source_code": self.source_code,
            "entity": self.entity,
            "observed_at": self.observed_at.isoformat(),
            "collected_at": self.collected_at.isoformat(),
            "description": self.description,
            "severity": self.severity,
            "raw": deepcopy(self.raw),
        }

    def to_row(self) -> dict[str, Any]:
        """Infrastructure EvidenceDraft ile uyumlu satır oluşturur.

        Veritabanı entegrasyonu bu çalışmanın kapsamı dışındadır.
        Bu metot yalnızca ortak veri biçimini korumak içindir.
        """

        return self.to_dict()

    def to_json(self) -> str:
        """Evidence kaydını JSON metnine dönüştürür."""

        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
        )
