"""Standart Infrastructure feature şeması (sürümlü).

İlkeler:
- Yalnızca GÖZLEMLENEN, açıklanabilir özellikler. Sağlayıcı türü (CDN/hosting vb.) etiketi YOKTUR:
  hosting kullanımı tek başına risk kanıtı değildir ve elle yazılmış listeler eskir.
- Hesaplanamayan özellik None'dır (0 değil). Eksik veri ne güvenli ne riskli sayılır.
- Ülke kodları registry kaynaklıdır; bu yüzden adları 'registry_country_*' şeklindedir (geolocation değildir).
- Şema değişirse FEATURE_SCHEMA_VERSION artırılır; saklanan feature'lar sürümüyle birlikte tutulur.
Alan açıklamaları dataclass meta verisindedir; docs/features.md bunlardan üretilir.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Optional

FEATURE_SCHEMA_VERSION = "1.0"


def _f(desc: str, *, default=None, factory=None, nullable: bool = False):
    meta = {"description": desc, "nullable": nullable}
    if factory is not None:
        return field(default_factory=factory, metadata=meta)
    return field(default=default, metadata=meta)


@dataclass
class IpFeatures:
    count_total: int = _f("Temizlenmiş benzersiz IP sayısı", default=0)
    count_v4: int = _f("IPv4 adres sayısı", default=0)
    count_v6: int = _f("IPv6 adres sayısı", default=0)
    has_ipv4: bool = _f("En az bir IPv4 var mı", default=False)
    has_ipv6: bool = _f("En az bir IPv6 var mı", default=False)
    is_dual_stack: bool = _f("Hem IPv4 hem IPv6 var mı", default=False)
    count_global: int = _f("Kategorisi 'global' olan IP sayısı", default=0)
    count_non_global: int = _f("Global olmayan (özel, loopback, geçiş vb.) IP sayısı", default=0)
    non_global_ratio: Optional[float] = _f("count_non_global / count_total (IP yoksa None)", nullable=True)
    category_counts: dict = _f("Adres kategorisine göre IP sayıları", factory=dict)
    ttl_known_count: int = _f("TTL değeri bilinen IP sayısı", default=0)
    ttl_min: Optional[int] = _f("En küçük TTL (sn)", nullable=True)
    ttl_max: Optional[int] = _f("En büyük TTL (sn)", nullable=True)
    ttl_mean: Optional[float] = _f("Ortalama TTL (sn)", nullable=True)
    ttl_distinct_count: Optional[int] = _f("Farklı TTL değeri sayısı", nullable=True)
    unique_slash24_count: int = _f("Benzersiz IPv4 /24 ağ sayısı", default=0)
    unique_slash64_count: int = _f("Benzersiz IPv6 /64 ağ sayısı", default=0)
    ipv4_mapped_count: int = _f("IPv4-mapped IPv6 adresi sayısı", default=0)
    transition_address_count: int = _f("6to4/Teredo/NAT64 geçiş adresi sayısı", default=0)


@dataclass
class AsnFeatures:
    lookup_ok_count: int = _f("ASN sorgusu başarılı olan IP sayısı", default=0)
    lookup_not_found_count: int = _f("ASN bulunamayan/sorgulanmayan IP sayısı", default=0)
    lookup_error_count: int = _f("ASN sorgusu hata veren IP sayısı", default=0)
    lookup_global_ok_ratio: Optional[float] = _f(
        "Global IP'ler içinde ASN sorgusu başarılı olanların oranı (global IP yoksa None)", nullable=True)
    unique_asn_count: int = _f("Benzersiz origin ASN sayısı", default=0)
    unique_prefix_count: int = _f("Benzersiz BGP prefix sayısı", default=0)
    primary_asn: Optional[int] = _f("En çok IP'ye sahip origin ASN (eşitlikte küçük ASN)", nullable=True)
    asn_ip_counts: dict = _f("ASN -> IP sayısı (anahtarlar metin)", factory=dict)
    multi_origin_ip_count: int = _f("Birden fazla origin ASN'li IP sayısı (multihoming olabilir)", default=0)
    asn_class_counts: dict = _f("ASN sınıfına (public/private/...) göre kayıt sayıları", factory=dict)
    has_non_public_asn: bool = _f("public olmayan (private/documentation/reserved/as_trans) ASN var mı", default=False)
    registries: list = _f("Görülen registry'ler (sıralı)", factory=list)
    registry_distinct_count: int = _f("Farklı registry sayısı", default=0)
    registry_country_codes: list = _f("Registry kayıtlarındaki ülke kodları (konum DEĞİL; sıralı)", factory=list)
    registry_country_distinct_count: int = _f("Farklı registry ülke kodu sayısı", default=0)
    as_names: list = _f("Benzersiz AS adları (sıralı)", factory=list)
    prefix_allocation_age_days_min: Optional[int] = _f(
        "En genç prefix tahsisinin gözlem tarihindeki yaşı (gün); gelecek tarihliler hariç", nullable=True)
    prefix_allocation_age_days_max: Optional[int] = _f("En eski prefix tahsisinin yaşı (gün)", nullable=True)
    prefix_v4_len_min: Optional[int] = _f("IPv4 BGP prefix uzunluğu, en küçük", nullable=True)
    prefix_v4_len_max: Optional[int] = _f("IPv4 BGP prefix uzunluğu, en büyük (en spesifik)", nullable=True)
    prefix_v6_len_min: Optional[int] = _f("IPv6 BGP prefix uzunluğu, en küçük", nullable=True)
    prefix_v6_len_max: Optional[int] = _f("IPv6 BGP prefix uzunluğu, en büyük (en spesifik)", nullable=True)


@dataclass
class NetworkFeatures:
    """Ağ/sağlayıcı yapısı: yalnızca ASN ve prefix dağılımından türetilir (etiketleme yok)."""
    single_asn: Optional[bool] = _f("Tüm başarılı kayıtlar tek ASN'de mi (başarılı kayıt yoksa None)", nullable=True)
    single_prefix: Optional[bool] = _f("Tüm başarılı kayıtlar tek prefix'te mi", nullable=True)
    spans_multiple_asns: Optional[bool] = _f("Birden fazla ASN'e yayılıyor mu", nullable=True)
    spans_multiple_registries: Optional[bool] = _f("Birden fazla registry'ye yayılıyor mu", nullable=True)
    ips_per_prefix_max: Optional[int] = _f("Aynı prefix'teki en yüksek IP sayısı", nullable=True)
    asn_diversity_ratio: Optional[float] = _f("benzersiz ASN / başarılı kayıt sayısı", nullable=True)


@dataclass
class ConsistencyFeatures:
    dns_resolved: bool = _f("DNS adres döndürdü mü (dns_status == 'resolved')", default=False)
    asn_records_missing_fields_count: int = _f("Eksik alanı olan ASN kaydı sayısı", default=0)
    missing_field_ratio: Optional[float] = _f("Eksik alanlı kayıt / ASN kaydı (kayıt yoksa None)", nullable=True)
    missing_field_counts: dict = _f("Alan adına göre eksik sayıları", factory=dict)
    asn_missing_record_count: int = _f("ASN kaydı hiç olmayan IP sayısı", default=0)
    all_ips_have_asn_record: Optional[bool] = _f("Her IP için ASN kaydı var mı (IP yoksa None)", nullable=True)
    ip_outside_prefix_count: int = _f("IP'si bildirilen prefix dışında kalan kayıt sayısı", default=0)
    unknown_registry_count: int = _f("Bilinmeyen registry değerli kayıt sayısı", default=0)
    allocation_in_future_count: int = _f("Tahsis tarihi gelecekte olan kayıt sayısı", default=0)
    invalid_ip_count: int = _f("Temizlemede atılan geçersiz IP sayısı", default=0)
    duplicates_removed_count: int = _f("Temizlemede kaldırılan yinelenen IP sayısı", default=0)
    collection_issue_count: int = _f("Toplama aşaması sorun sayısı", default=0)
    cleaning_issue_count: int = _f("Temizleme aşaması sorun sayısı", default=0)
    issue_counts: dict = _f("Sorun türüne göre sayılar", factory=dict)


@dataclass
class InfrastructureFeatures:
    schema_version: str = FEATURE_SCHEMA_VERSION
    domain: str = ""
    dns_status: str = ""
    observed_at: str = ""
    ip: IpFeatures = field(default_factory=IpFeatures)
    asn: AsnFeatures = field(default_factory=AsnFeatures)
    network: NetworkFeatures = field(default_factory=NetworkFeatures)
    consistency: ConsistencyFeatures = field(default_factory=ConsistencyFeatures)

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


_GROUPS = {"ip": IpFeatures, "asn": AsnFeatures, "network": NetworkFeatures, "consistency": ConsistencyFeatures}


def feature_definitions() -> list[dict]:
    """Şema tanımları: [{name, group, type, nullable, description}] (dokümantasyon ve testler için)."""
    out = []
    for group, cls in _GROUPS.items():
        for f in dataclasses.fields(cls):
            out.append({"name": f"{group}.{f.name}", "group": group, "type": str(f.type).replace("Optional[", "").rstrip("]")
                        if str(f.type).startswith("Optional[") else str(f.type),
                        "nullable": f.metadata["nullable"], "description": f.metadata["description"]})
    return out
