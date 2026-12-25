"""Testler için sahte DNS taşıyıcısı. Değer: yanıt nesnesi, Exception örneği veya sıralı liste."""
from modules.infrastructure.collectors.errors import DnsNotFound


class FakeTransport:
    def __init__(self, responses: dict):
        self.responses = {k: (list(v) if isinstance(v, list) else v) for k, v in responses.items()}
        self.calls: list[tuple] = []

    def _answer(self, key):
        self.calls.append(key)
        if key not in self.responses:
            raise DnsNotFound(key[0])
        val = self.responses[key]
        if isinstance(val, list):
            item = val.pop(0) if len(val) > 1 else val[0]
        else:
            item = val
        if isinstance(item, Exception):
            raise item
        return item

    def resolve_addresses(self, name, record_type):
        return self._answer((name, record_type))

    def resolve_txt(self, name):
        return self._answer((name, "TXT"))
