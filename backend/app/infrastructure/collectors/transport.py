"""DNS taşıma soyutlaması: iş mantığı dnspython'a doğrudan bağımlı olmaz (test edilebilirlik)."""
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class AddressAnswer:
    addresses: list[str]
    ttl: int


@dataclass(frozen=True)
class TxtAnswer:
    strings: list[str]
    ttl: int


class DnsTransport(Protocol):
    def resolve_addresses(self, name: str, record_type: str) -> AddressAnswer: ...
    def resolve_txt(self, name: str) -> TxtAnswer: ...
