"""Açıklanabilir, test edilebilir kural seti (v1.0). Her kural bir 'Rule' kaydıdır: kod, kategori, varsayılan severity,
açıklama ve değerlendirme fonksiyonu. Kurallar yalnızca CleanedCollection ve InfrastructureFeatures okur.

Severity felsefesi (proje kararı, Aşama 8'de skorla birlikte gözden geçirilecek):
- Veri eksikliği ve tek başına belirsiz durumlar 'info' düzeyindedir; eksik veri risk sayılmaz.
- Yalnızca açık tutarsızlıklar 'low' olur. Varsayılan kural setinde 'low' üstü severity yoktur: tek bir
  altyapı sinyali yüksek risk kanıtı değildir; yükseltme, birden çok bağımsız kanıtın birleşimiyle (Aşama 7-8) yapılır.
- Hosting/CDN kullanımı ve IP geolocation/registry ülkesi risk kanıtı olarak kullanılmaz.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from modules.infrastructure.features.schema import InfrastructureFeatures
from modules.infrastructure.models import CleanedCollection

from .config import AnalyzerConfig

RULES_VERSION = "1.1"   # 1.1: anomali kuralları (geçmiş karşılaştırması) eklendi


@dataclass
class RuleContext:
    cleaned: CleanedCollection
    features: InfrastructureFeatures
    config: AnalyzerConfig

    def value(self, name: str):
        if "." not in name:
            return getattr(self.features, name)
        group, attr = name.split(".", 1)
        return getattr(getattr(self.features, group), attr)

    def basis(self, *names: str) -> list[dict]:
        return [{"feature": n, "value": self.value(n)} for n in names]


@dataclass
class Outcome:
    rationale: str
    affected: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    basis: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    category: str
    severity: str
    description: str
    evaluate: Callable[[RuleContext], Optional[Outcome]]


def _origin_asns(c: RuleContext) -> list[int]:
    return sorted({n for a in c.cleaned.asns if a.lookup_status == "ok" for n in a.origin_asns})


def _join(items, limit=5):
    items = list(items)
    s = ", ".join(str(i) for i in items[:limit])
    return s + (f" ve {len(items) - limit} diğeri" if len(items) > limit else "")


# ---------------------------------------------------------------- veri kalitesi / kullanılabilirlik
def r_nxdomain(c: RuleContext):
    if c.cleaned.dns_status != "nxdomain":
        return None
    return Outcome("DNS sorgusu bu alan adı için kayıt bulunmadığını (NXDOMAIN) bildirdi. Analiz edilecek IP/ASN altyapısı yok. "
                   "Bu, tek başına güvenli ya da riskli olduğu anlamına gelmez: alan adı kayıtlı olmayabilir, süresi dolmuş olabilir "
                   "veya kullanılan çözümleyici sonuç vermiyor olabilir.", basis=c.basis("dns_status", "ip.count_total"))


def r_no_addresses(c: RuleContext):
    if c.cleaned.dns_status != "no_addresses":
        return None
    return Outcome("Alan adı DNS'te mevcut ancak A/AAAA kaydı döndürmedi (yalnızca başka kayıt tipleri olabilir, ör. MX/TXT). "
                   "Web altyapısı analizi için IP verisi yok; bu durum risk olarak yorumlanmaz.",
                   basis=c.basis("dns_status", "ip.count_total"))


def r_dns_error(c: RuleContext):
    if c.cleaned.dns_status != "error":
        return None
    return Outcome("DNS çözümlemesi hata ile sonuçlandı (zaman aşımı veya sunucu hatası). Altyapı hakkında sonuç çıkarılamaz; "
                   "bu bir risk bulgusu değil, eksik veridir. Daha sonra veya farklı bir çözümleyiciyle tekrar denenmelidir.",
                   basis=c.basis("dns_status", "consistency.collection_issue_count"),
                   details={"issue_counts": c.features.consistency.issue_counts})


def r_truncated(c: RuleContext):
    n = c.features.consistency.issue_counts.get("ip_limit_exceeded", 0)
    if not n:
        return None
    return Outcome("Alan adı yapılandırılmış sınırdan fazla IP döndürdü; yalnızca ilk kısmı analiz edildi. Sonuçlar tüm kayıt "
                   "kümesini temsil etmeyebilir.", basis=c.basis("ip.count_total", "consistency.issue_counts"))


def r_asn_failed(c: RuleContext):
    bad = [a for a in c.cleaned.asns if a.lookup_status == "error"]
    if not bad:
        return None
    return Outcome(f"{len(bad)} IP için ASN sorgusu tamamlanamadı ({_join(a.ip for a in bad)}). Bu IP'ler için ağ/ASN değerlendirmesi "
                   "yapılamadı. Eksik veri güvenli ya da riskli sayılmaz; yalnızca sonucun güvenilirliğini (confidence) düşürür.",
                   affected=[a.ip for a in bad], details={"errors": {a.ip: a.error_message for a in bad}},
                   basis=c.basis("asn.lookup_error_count", "asn.lookup_global_ok_ratio"))


def r_not_announced(c: RuleContext):
    cat = {i.ip: i.category for i in c.cleaned.ips}
    nf = [a for a in c.cleaned.asns if a.lookup_status == "not_found" and cat.get(a.ip) == "global"]
    if not nf:
        return None
    return Outcome(f"Genel (global) kategoride {len(nf)} IP için kaynakta BGP prefix/ASN kaydı bulunamadı ({_join(a.ip for a in nf)}). "
                   "Adres şu an yönlendirilmiyor, yeni duyurulmuş olabilir veya kaynak verisi (4 saatlik gecikme) güncel olmayabilir. "
                   "Tek başına kesin bir sonuç değildir; başka bir kaynakla doğrulanması önerilir.",
                   affected=[a.ip for a in nf], basis=c.basis("asn.lookup_not_found_count", "ip.count_global"))


def r_incomplete_meta(c: RuleContext):
    miss = [a for a in c.cleaned.asns if a.lookup_status == "ok" and a.missing_fields]
    if not miss:
        return None
    counts = {}
    for a in miss:
        for m in a.missing_fields:
            counts[m] = counts.get(m, 0) + 1
    return Outcome(f"{len(miss)} ASN kaydında bazı alanlar eksik ({_join(sorted(counts))}). Eksik alanlar tahmin edilmedi; "
                   "yalnızca veri bütünlüğünü etkiler.", affected=[a.ip for a in miss], details={"missing_field_counts": counts},
                   basis=c.basis("consistency.asn_records_missing_fields_count", "consistency.missing_field_counts"))


def r_registry_meta(c: RuleContext):
    f = c.features.consistency
    if not (f.unknown_registry_count or f.allocation_in_future_count):
        return None
    return Outcome(f"Registry metadatasında tutarsızlık: tanınmayan registry değeri {f.unknown_registry_count}, "
                   f"gelecek tarihli tahsis {f.allocation_in_future_count} kayıtta. Kaynak verisi hatalı veya beklenmedik biçimde olabilir; "
                   "bu alanlar analizde dikkate alınmadı.",
                   affected=[a.ip for a in c.cleaned.asns if {"unknown_registry", "allocation_in_future"} & set(a.flags)],
                   basis=c.basis("consistency.unknown_registry_count", "consistency.allocation_in_future_count"))


# ---------------------------------------------------------------- altyapı özellikleri (nötr)
def r_profile(c: RuleContext):
    a, i = c.features.asn, c.features.ip
    if a.lookup_ok_count == 0:
        return None
    origin = _origin_asns(c)
    names = f"; adlar: {_join(a.as_names)}" if a.as_names else ""
    return Outcome(
        f"{i.count_total} IP (IPv4: {i.count_v4}, IPv6: {i.count_v6}); {a.unique_asn_count} origin ASN ({_join('AS' + str(n) for n in origin)}{names}), "
        f"{a.unique_prefix_count} BGP prefix, registry: {_join(a.registries) or 'bilinmiyor'}. Registry ülke kodları "
        "kayıt bilgisidir, fiziksel konum değildir. Barındırma/CDN kullanımı tek başına risk kanıtı değildir.",
        affected=[f"AS{n}" for n in origin],
        details={"asn_ip_counts": a.asn_ip_counts, "registries": a.registries, "registry_country_codes": a.registry_country_codes},
        basis=c.basis("ip.count_total", "asn.unique_asn_count", "asn.unique_prefix_count", "asn.primary_asn", "asn.registries"))


def r_no_ipv6(c: RuleContext):
    if c.features.ip.has_ipv4 and not c.features.ip.has_ipv6:
        return Outcome("Yalnızca IPv4 kaydı var (AAAA yok). IPv6 desteğinin olmaması yaygındır ve risk göstergesi değildir; "
                       "yalnızca altyapı özelliği olarak not edilir.", basis=c.basis("ip.has_ipv4", "ip.has_ipv6"))


def r_no_ipv4(c: RuleContext):
    if c.features.ip.has_ipv6 and not c.features.ip.has_ipv4:
        return Outcome("Yalnızca IPv6 kaydı var (A yok). Bazı istemciler bu alan adına erişemeyebilir; risk göstergesi değildir.",
                       basis=c.basis("ip.has_ipv4", "ip.has_ipv6"))


def r_multiple_asns(c: RuleContext):
    a = c.features.asn
    if a.unique_asn_count < c.config.multiple_asn_threshold:
        return None
    origin = _origin_asns(c)
    return Outcome(f"Alan adı {a.unique_asn_count} farklı origin ASN'e dağılmış ({_join('AS' + str(n) for n in origin)}). "
                   "Çoklu sağlayıcı/CDN, yedeklilik veya geçiş dönemi yaygın nedenlerdir; tek başına risk göstergesi değildir. "
                   "Zaman içindeki değişim ayrıca (Aşama 7) bağlamıyla değerlendirilir.",
                   affected=[f"AS{n}" for n in origin], details={"asn_ip_counts": a.asn_ip_counts, "origin_asns": origin},
                   basis=c.basis("asn.unique_asn_count", "asn.asn_ip_counts"))


def r_multi_origin(c: RuleContext):
    m = [a for a in c.cleaned.asns if a.lookup_status == "ok" and len(a.origin_asns) > 1]
    if not m:
        return None
    return Outcome(f"{len(m)} IP için prefix birden fazla origin ASN tarafından duyuruluyor. Multihoming ve anycast yaygın meşru "
                   "nedenlerdir; tek başına risk kanıtı değildir.", affected=[a.ip for a in m],
                   details={a.ip: a.origin_asns for a in m}, basis=c.basis("asn.multi_origin_ip_count"))


def r_short_ttl(c: RuleContext):
    i = c.features.ip
    if not i.ttl_known_count or i.ttl_max is None or i.ttl_max > c.config.short_ttl_seconds:
        return None
    return Outcome(f"Tüm kayıtların TTL değeri {c.config.short_ttl_seconds} sn veya altında (en büyük: {i.ttl_max} sn). Kısa TTL; yük dengeleme, "
                   "CDN ve failover için yaygındır, tek başına anlam taşımaz. IP değişim sıklığı geçmiş analizlerle (Aşama 7) incelenir.",
                   basis=c.basis("ip.ttl_min", "ip.ttl_max", "ip.ttl_known_count"))


def r_recent_alloc(c: RuleContext):
    d = c.features.asn.prefix_allocation_age_days_min
    if d is None or d >= c.config.recent_allocation_days:
        return None
    return Outcome(f"En genç prefix tahsisi {d} gün önce yapılmış (eşik: {c.config.recent_allocation_days} gün). Yeni tahsisler meşru yeni ağlarda "
                   "da yaygındır; tahsis tarihi alan adının veya barındırmanın başlangıç tarihini göstermez.",
                   basis=c.basis("asn.prefix_allocation_age_days_min"))


def r_transition(c: RuleContext):
    f = c.features.ip
    if not (f.transition_address_count or f.ipv4_mapped_count):
        return None
    aff = [i.ip for i in c.cleaned.ips if i.category == "transition" or "ipv4_mapped" in i.flags]
    return Outcome(f"{len(aff)} IPv6 adresi geçiş/uyumluluk türünde (6to4, Teredo, NAT64 veya IPv4-mapped). Bunlar genel DNS'te nadirdir; "
                   "çoğunlukla eski veya yanlış yapılandırılmış kayıtlara işaret eder, tek başına risk kanıtı değildir.",
                   affected=aff, basis=c.basis("ip.transition_address_count", "ip.ipv4_mapped_count"))


# ---------------------------------------------------------------- göstergeler (açık tutarsızlıklar)
_NON_ROUTABLE = ("private", "loopback", "link_local", "multicast", "carrier_grade_nat", "documentation",
                 "benchmarking", "unspecified", "reserved")


NON_ROUTABLE_CATEGORIES = _NON_ROUTABLE


def r_non_global(c: RuleContext):
    bad = [i for i in c.cleaned.ips if i.category in _NON_ROUTABLE]
    if not bad:
        return None
    by_cat = {}
    for i in bad:
        by_cat.setdefault(i.category, []).append(i.ip)
    return Outcome(
        f"{len(bad)} adres genel internette yönlendirilemeyen aralıklarda ({_join(sorted(by_cat))}): {_join(i.ip for i in bad)}. "
        "Olası nedenler: iç ağ/split-horizon DNS, yanlış yapılandırma, test kayıtları veya DNS filtreleme/sinkhole uygulayan bir "
        "çözümleyici (ör. ISP ya da güvenlik DNS'i). Sonucu doğrulamak için farklı bir çözümleyiciyle tekrar sorgulayın.",
        affected=[i.ip for i in bad], details={"by_category": by_cat, "all_addresses_non_global": len(bad) == len(c.cleaned.ips)},
        basis=c.basis("ip.category_counts", "ip.count_non_global", "ip.non_global_ratio"))


def r_non_public_asn(c: RuleContext):
    bad = [a for a in c.cleaned.asns if a.lookup_status == "ok" and a.asn_class and a.asn_class != "public"]
    if not bad:
        return None
    return Outcome(f"{len(bad)} IP, genel olmayan sınıftaki ASN'lerden duyuruluyor ({_join(sorted({f'AS{a.asn} ({a.asn_class})' for a in bad}))}). "
                   "Özel/dokümantasyon/ayrılmış ASN'ler normalde genel yönlendirmede görünmez; rota sızıntısı veya sağlayıcının özel ASN "
                   "kullanımı olabilir. BGP verisiyle doğrulanması önerilir.", affected=[a.ip for a in bad],
                   details={a.ip: {"asn": a.asn, "class": a.asn_class} for a in bad},
                   basis=c.basis("asn.asn_class_counts", "asn.has_non_public_asn"))


def r_outside_prefix(c: RuleContext):
    bad = [a for a in c.cleaned.asns if "ip_outside_prefix" in a.flags]
    if not bad:
        return None
    return Outcome(f"{len(bad)} IP, kaynağın bildirdiği BGP prefix'inin dışında kalıyor ({_join(a.ip for a in bad)}). Kaynak yanıtı kendi içinde tutarsız; "
                   "veri hatası olabilir. Bu IP'lerin ASN bilgisi güvenilir kabul edilmemeli, yeniden sorgulanmalıdır.",
                   affected=[a.ip for a in bad], details={a.ip: a.bgp_prefix for a in bad},
                   basis=c.basis("consistency.ip_outside_prefix_count"))


RULES: list[Rule] = [
    Rule("DNS_NXDOMAIN", "Alan adı DNS'te bulunamadı", "data_quality", "info", "dns_status = nxdomain", r_nxdomain),
    Rule("DNS_NO_ADDRESSES", "A/AAAA kaydı yok", "data_quality", "info", "dns_status = no_addresses", r_no_addresses),
    Rule("DNS_RESOLUTION_ERROR", "DNS çözümleme hatası", "data_quality", "info", "dns_status = error", r_dns_error),
    Rule("ANALYSIS_TRUNCATED", "IP listesi sınırlandırıldı", "data_quality", "info", "ip_limit_exceeded sorunu var", r_truncated),
    Rule("ASN_LOOKUP_FAILED", "ASN sorgusu tamamlanamadı", "data_quality", "info", "Herhangi bir IP için lookup_status = error", r_asn_failed),
    Rule("ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP", "Global IP için BGP kaydı bulunamadı", "indicator", "low",
         "Global kategorideki IP için lookup_status = not_found", r_not_announced),
    Rule("INCOMPLETE_ASN_METADATA", "ASN metadatası eksik", "data_quality", "info", "Başarılı kayıtta eksik alan var", r_incomplete_meta),
    Rule("INCONSISTENT_REGISTRY_METADATA", "Registry metadatası tutarsız", "data_quality", "info",
         "Bilinmeyen registry veya gelecek tarihli tahsis", r_registry_meta),
    Rule("INFRA_PROFILE", "Altyapı özeti", "characteristic", "info", "En az bir başarılı ASN kaydı", r_profile),
    Rule("NO_IPV6", "IPv6 kaydı yok", "characteristic", "info", "IPv4 var, IPv6 yok", r_no_ipv6),
    Rule("NO_IPV4", "IPv4 kaydı yok", "characteristic", "info", "IPv6 var, IPv4 yok", r_no_ipv4),
    Rule("MULTIPLE_ASNS", "Birden fazla ASN'e dağılmış", "characteristic", "info",
         "Benzersiz ASN sayısı ≥ multiple_asn_threshold", r_multiple_asns),
    Rule("MULTI_ORIGIN_ASN", "Prefix birden fazla origin ASN'den duyuruluyor", "characteristic", "info",
         "origin_asns > 1 olan kayıt var", r_multi_origin),
    Rule("SHORT_DNS_TTL", "Kısa DNS TTL", "characteristic", "info", "En büyük TTL ≤ short_ttl_seconds", r_short_ttl),
    Rule("RECENT_PREFIX_ALLOCATION", "Yakın tarihli prefix tahsisi", "characteristic", "info",
         "En genç tahsis yaşı < recent_allocation_days", r_recent_alloc),
    Rule("TRANSITION_OR_MAPPED_ADDRESS", "Geçiş/IPv4-mapped IPv6 adresi", "characteristic", "info",
         "6to4/Teredo/NAT64 veya IPv4-mapped adres var", r_transition),
    Rule("NON_GLOBAL_IP_IN_PUBLIC_DNS", "Yönlendirilemeyen IP adresi DNS'te", "indicator", "low",
         "Özel/loopback/link-local/CGNAT/dokümantasyon/ayrılmış vb. adres", r_non_global),
    Rule("NON_PUBLIC_ASN_ORIGIN", "Genel olmayan ASN'den duyuru", "indicator", "low",
         "asn_class ≠ public", r_non_public_asn),
    Rule("IP_OUTSIDE_REPORTED_PREFIX", "IP bildirilen prefix dışında", "indicator", "low",
         "Kaynak prefix'i IP'yi kapsamıyor", r_outside_prefix),
]
