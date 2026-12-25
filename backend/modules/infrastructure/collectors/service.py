"""Toplama orkestrasyonu: domain -> A/AAAA -> ASN."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable

from modules.infrastructure.models import CollectionIssue, CollectionResult

from .cymru import CymruAsnClient
from .dns_collector import collect_addresses
from .domain_input import normalize_domain
from .transport import DnsTransport


class InfrastructureCollector:
    def __init__(self, transport: DnsTransport, cymru: CymruAsnClient, *, retry_attempts: int = 3,
                 max_ips: int = 20, sleep: Callable[[float], None] = time.sleep):
        self._t, self._cymru = transport, cymru
        self._attempts, self._max_ips, self._sleep = retry_attempts, max_ips, sleep

    def collect(self, raw_domain: str) -> CollectionResult:
        """Geçersiz domain için InvalidDomainError fırlatır; diğer hatalar result.issues'a yazılır."""
        domain = normalize_domain(raw_domain)
        collected_at = datetime.now(timezone.utc)
        outcome = collect_addresses(domain, self._t, retry_attempts=self._attempts, sleep=self._sleep)
        result = CollectionResult(domain, collected_at, outcome.status, list(outcome.ips),
                                  issues=list(outcome.issues))
        if len(result.ips) > self._max_ips:
            result.issues.append(CollectionIssue(
                "collection", domain, "ip_limit_exceeded",
                f"{len(result.ips)} IP bulundu; yalnızca ilk {self._max_ips} işlendi."))
            result.ips = result.ips[: self._max_ips]
        for rip in result.ips:
            info = self._cymru.lookup(rip.ip)
            result.asns.append(info)
            if info.lookup_status == "error":
                result.issues.append(CollectionIssue("collection", rip.ip, "asn_lookup_error",
                                                     info.error_message or "bilinmeyen hata"))
            for w in info.warnings:
                result.issues.append(CollectionIssue("collection", rip.ip, "asn_warning", w))
        return result


def build_collector(settings) -> InfrastructureCollector:
    from .cymru import CymruAsnClient
    from .dns_transport import DnsPythonTransport
    from .resilience import MinIntervalLimiter

    servers = [s.strip() for s in settings.dns_nameservers.split(",") if s.strip()] or None
    transport = DnsPythonTransport(timeout=settings.dns_timeout_seconds, nameservers=servers)
    cymru = CymruAsnClient(transport, limiter=MinIntervalLimiter(settings.cymru_min_interval_seconds),
                           retry_attempts=settings.dns_retry_attempts)
    return InfrastructureCollector(transport, cymru, retry_attempts=settings.dns_retry_attempts,
                                   max_ips=settings.max_ips_per_domain)
