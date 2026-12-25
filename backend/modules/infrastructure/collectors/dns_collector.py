"""Domain için A/AAAA kayıtlarını toplar (IPv4/IPv6 ayrımı, çoklu IP, TTL)."""
import ipaddress
import time
from dataclasses import dataclass, field
from typing import Callable

from modules.infrastructure.models import CollectionIssue, ResolvedIP

from .errors import DnsError, DnsNoData, DnsNotFound, DnsTemporaryFailure, DnsTimeout
from .resilience import retry_call
from .transport import DnsTransport


@dataclass
class DnsOutcome:
    status: str                     # resolved | nxdomain | no_addresses | error
    ips: list[ResolvedIP] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)


def collect_addresses(domain: str, transport: DnsTransport, *, retry_attempts: int = 3,
                      base_delay: float = 0.5, sleep: Callable[[float], None] = time.sleep) -> DnsOutcome:
    ips: list[ResolvedIP] = []
    issues: list[CollectionIssue] = []
    seen: set[str] = set()
    nxdomain = had_error = False

    for rtype, version in (("A", 4), ("AAAA", 6)):
        try:
            ans = retry_call(lambda: transport.resolve_addresses(domain, rtype),
                             attempts=retry_attempts, base_delay=base_delay,
                             retry_on=(DnsTimeout, DnsTemporaryFailure), sleep=sleep)
        except DnsNotFound:
            nxdomain = True
            break
        except DnsNoData:
            continue                      # bu tipte kayıt olmaması normaldir
        except DnsError as exc:
            had_error = True
            issues.append(CollectionIssue("collection", domain, exc.kind, f"{rtype}: {exc}"))
            continue
        for addr in ans.addresses:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                issues.append(CollectionIssue("collection", domain, "invalid_address",
                                              f"{rtype} yanıtında geçersiz adres: {addr!r}"))
                continue
            if ip.version != version:
                issues.append(CollectionIssue("collection", domain, "address_family_mismatch",
                                              f"{rtype} yanıtında IPv{ip.version} adresi: {ip}"))
                continue
            key = str(ip)
            if key in seen:
                continue
            seen.add(key)
            ips.append(ResolvedIP(key, version, rtype, ans.ttl))

    if ips:
        status = "resolved"
    elif nxdomain:
        status = "nxdomain"
    elif had_error:
        status = "error"
    else:
        status = "no_addresses"
    return DnsOutcome(status, ips, issues)
