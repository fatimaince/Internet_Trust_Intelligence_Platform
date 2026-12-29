"""dnspython tabanlı gerçek DNS taşıyıcısı. Hataları kendi hata türlerimize çevirir."""
import dns.exception
import dns.name
import dns.resolver

from .errors import DnsError, DnsNoData, DnsNotFound, DnsTemporaryFailure, DnsTimeout
from .transport import AddressAnswer, TxtAnswer


class DnsPythonTransport:
    def __init__(self, timeout: float = 5.0, nameservers: list[str] | None = None):
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout                 # toplam süre
        self._resolver.timeout = min(timeout, 2.0)        # sunucu başına süre
        if nameservers:
            self._resolver.nameservers = nameservers

    def _resolve(self, name: str, rdtype: str):
        try:
            return self._resolver.resolve(name, rdtype)
        except dns.resolver.NXDOMAIN as exc:
            raise DnsNotFound(name) from exc
        except dns.resolver.NoAnswer as exc:
            raise DnsNoData(f"{name} {rdtype}: kayıt yok") from exc
        except dns.resolver.NoNameservers as exc:
            raise DnsTemporaryFailure(f"{name}: sunucu hatası/ulaşılamıyor") from exc
        except dns.exception.Timeout as exc:
            raise DnsTimeout(f"{name}: zaman aşımı") from exc
        except (dns.name.NameError, dns.exception.DNSException) as exc:
            raise DnsError(f"{name}: {type(exc).__name__}") from exc

    def resolve_addresses(self, name: str, record_type: str) -> AddressAnswer:
        answer = self._resolve(name, record_type)
        return AddressAnswer([r.address for r in answer], int(answer.rrset.ttl))

    def resolve_txt(self, name: str) -> TxtAnswer:
        answer = self._resolve(name, "TXT")
        strings = [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
        return TxtAnswer(strings, int(answer.rrset.ttl))
