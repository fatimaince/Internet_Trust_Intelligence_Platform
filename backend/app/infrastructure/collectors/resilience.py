"""Yeniden deneme, hız sınırlama ve TTL önbelleği."""
import threading
import time
from typing import Callable, Tuple, Type, TypeVar

T = TypeVar("T")


def retry_call(fn: Callable[[], T], *, attempts: int = 3, base_delay: float = 0.5,
               retry_on: Tuple[Type[BaseException], ...] = (Exception,),
               sleep: Callable[[float], None] = time.sleep) -> T:
    """fn'i en fazla `attempts` kez dener (üstel geri çekilme: base, 2*base, ...)."""
    attempts = max(1, attempts)
    for i in range(attempts):
        try:
            return fn()
        except retry_on:
            if i == attempts - 1:
                raise
            sleep(base_delay * (2 ** i))
    raise RuntimeError("unreachable")  # pragma: no cover


class MinIntervalLimiter:
    """Ardışık sorgular arasında en az `min_interval` saniye bırakır (iş parçacığı güvenli)."""

    def __init__(self, min_interval: float, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self._interval, self._clock, self._sleep = max(0.0, min_interval), clock, sleep
        self._next_allowed = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            delay = self._next_allowed - now
            if delay > 0:
                self._sleep(delay)
            self._next_allowed = max(now, self._next_allowed) + self._interval


class TtlCache:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic, max_size: int = 2048):
        self._clock, self._max = clock, max_size
        self._data: dict = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            expires, value = item
            if self._clock() >= expires:
                del self._data[key]
                return None
            return value

    def set(self, key, value, ttl: float) -> None:
        if ttl <= 0:
            return
        with self._lock:
            if len(self._data) >= self._max and key not in self._data:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (self._clock() + ttl, value)
