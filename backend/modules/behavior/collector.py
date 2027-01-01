
"""Behavior HTTP veri toplama modülü.

HTTP/HTTPS yanıtlarını toplar ve ekibin ortak JSON standardında döndürür.
Bu modül yalnızca veri toplar; risk analizi yapmaz.
"""

from __future__ import annotations

import logging
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from uuid import UUID

from pathlib import Path
from typing import Optional, Union
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from common.envelope import (
    CollectionEnvelope,
    empty_raw_data,
    save_record,
)

from .raw_data import BehaviorRawData
from .targets import InvalidTarget, parse_target
from .transport import BehaviorTransport, HttpxPinnedTransport

logger = logging.getLogger(__name__)

MODULE_NAME = "behavior"

REDIRECT_CODES = {301, 302, 303, 307, 308}

MAX_REDIRECTS = 5
MAX_BODY_SIZE = 1_000_000
BODY_READ_CHUNK_SIZE = 64 * 1024
DEFAULT_TIMEOUT = 10.0
BODY_LIMIT = "Yanıt gövdesi 1 MB okuma sınırını aştı."
TLS_ERROR = "tls_certificate_invalid"
TIME_LIMIT = "collection_timeout"
# Bound blocking DNS and HTTP work even if the OS resolver stalls.
_workers = ThreadPoolExecutor(max_workers=8, thread_name_prefix="behavior-http")

USER_AGENT = "InternetTrustIntelligenceBehaviorCollector/1.0"


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise httpx.TimeoutException(TIME_LIMIT)
    return left


def _caused_by(exc: BaseException, kind: type[BaseException]) -> bool:
    # httpcore and httpx wrap the original socket/TLS exceptions.
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, kind):
            return True
        exc = exc.__cause__
    return False


def _read_limited_body(
    response: httpx.Response, deadline: float,
) -> tuple[bytes, bool]:
    """Yanıt gövdesini en fazla 1 MB okuyarak belleği korur."""

    body_parts = []
    body_size = 0
    truncated = False

    for chunk in response.iter_bytes(chunk_size=BODY_READ_CHUNK_SIZE):
        _remaining(deadline)
        if not chunk:
            continue

        remaining = MAX_BODY_SIZE - body_size

        if remaining <= 0:
            truncated = True
            break

        body_parts.append(chunk[:remaining])
        body_size += min(len(chunk), remaining)

        if len(chunk) > remaining:
            truncated = True
            break

    return b"".join(body_parts), truncated


def _error_record(
    target_value: Optional[str],
    assessment_id: str,
    message: str,
) -> dict:
    """Başarısız hedef doğrulamasını ortak formata dönüştürür."""

    return CollectionEnvelope(
        assessment_id=assessment_id,
        module=MODULE_NAME,
        target=(target_value or "").strip() or "(boş)",
        sources=[],
        collection_status="failed",
        raw_data=empty_raw_data(MODULE_NAME),
        error=message,
    ).model_dump()


def collect(
    target_value: Optional[str],
    assessment_id: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    transport: Optional[BehaviorTransport] = None,
) -> dict:
    """
    Bir URL'den HTTP davranış verilerini toplar.

    404 gibi HTTP yanıtları da başarılı veri toplama olarak değerlendirilir.
    Bağlantı hataları failed veya partial olarak kaydedilir.
    """

    if not isinstance(assessment_id, str) or not assessment_id.strip():
        raise ValueError("assessment_id geçerli, boş olmayan bir UUID olmalı")
    try:
        UUID(assessment_id)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("assessment_id geçerli, boş olmayan bir UUID olmalı") from exc

    deadline = time.monotonic() + timeout
    job = _workers.submit(_collect, target_value, assessment_id, deadline, max_redirects, transport)
    try:
        return job.result(timeout=max(0, deadline - time.monotonic()))
    except TimeoutError:
        job.cancel()
        return _error_record(target_value, assessment_id, TIME_LIMIT)


def _collect(target_value, assessment_id, deadline, max_redirects, transport):
    if time.monotonic() >= deadline:
        return _error_record(target_value, assessment_id, TIME_LIMIT)
    try:
        target = parse_target(target_value)

    except InvalidTarget:
        return _error_record(
            target_value,
            assessment_id,
            "Geçersiz hedef.",
        )

    raw_data = empty_raw_data(MODULE_NAME)

    redirect_chain = []
    errors = []

    total_response_time = 0.0

    final_status = None
    final_url = target.url
    final_headers = {}
    final_body = b""
    final_encoding = "utf-8"

    body_read = False

    current_target = target
    transport = transport or HttpxPinnedTransport()

    try:
        for hop in range(max_redirects + 1):
            start_time = time.perf_counter()

            with ExitStack() as stack:
                def open_response(candidate):
                    return stack.enter_context(transport.stream(
                        candidate, timeout=_remaining(deadline),
                        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*"},
                    ))

                try:
                    response = open_response(current_target)
                except (httpx.ConnectError, ConnectionRefusedError) as exc:
                    # Only a bare host and a refused initial TCP connection.
                    # Never replay a URL, redirect, TLS failure or timeout over HTTP.
                    if (hop or target.original.lower() != target.host
                            or not _caused_by(exc, ConnectionRefusedError)):
                        raise
                    _remaining(deadline)
                    current_target = parse_target(f"http://{target.host}/")
                    response = open_response(current_target)
                _remaining(deadline)

                status_code = response.status_code
                location = response.headers.get("location")

                # Yönlendirme varsa yeni hedefi kontrol et.
                if status_code in REDIRECT_CODES and location:

                    try:
                        next_url = urljoin(str(response.url), location)
                        # parse_target accepts bare domains, but Location must resolve to HTTP(S).
                        if urlsplit(next_url).scheme not in ("http", "https"):
                            next_url = ""
                    except ValueError:
                        next_url = ""

                    redirect_chain.append({
                        "from": str(response.url),
                        "status_code": status_code,
                        "to": next_url,
                    })

                    # Only a validated target advances the loop. For every other case
                    # retain this response using the normal final-response path below.
                    if hop >= max_redirects:
                        errors.append("Maksimum yönlendirme sayısına ulaşıldı.")
                    elif not next_url:
                        errors.append("Yönlendirme hedefi reddedildi.")
                    else:
                        try:
                            _remaining(deadline)
                            next_target = parse_target(next_url)
                        except InvalidTarget:
                            errors.append("Yönlendirme hedefi reddedildi.")
                        else:
                            total_response_time += time.perf_counter() - start_time
                            current_target = next_target
                            continue

                # Son HTTP yanıtını kaydet.
                final_status = status_code
                final_url = str(response.url)
                final_headers = dict(response.headers)
                final_encoding = response.encoding or "utf-8"

                final_body, body_truncated = (
                    _read_limited_body(response, deadline)
                )

                body_read = True
                elapsed = time.perf_counter() - start_time
                total_response_time += elapsed

                if body_truncated:
                    errors.append(BODY_LIMIT)

                break

        else:
            errors.append(
                "HTTP yanıtı alınmadan yönlendirme döngüsü oluştu."
            )

    except (httpx.HTTPError, InvalidTarget, OSError) as exc:

        if _caused_by(exc, ssl.SSLCertVerificationError):
            errors.append(TLS_ERROR)
        elif isinstance(exc, (httpx.TimeoutException, TimeoutError)):
            errors.append(TIME_LIMIT)
        else:
            errors.append("HTTP isteği tamamlanamadı.")

        logger.warning("Behavior collection failed (%s)", type(exc).__name__)

    # Toplanan ham verileri ortak Behavior şablonuna aktar.
    raw_data["status_code"] = final_status
    raw_data["redirect_count"] = len(redirect_chain)
    raw_data["redirect_chain"] = redirect_chain

    if final_status is not None:
        if body_read:
            raw_data["response_time_seconds"] = round(total_response_time, 4)

        raw_data["https_enabled"] = (
            urlsplit(final_url).scheme.lower() == "https"
        )

        raw_data["content_type"] = final_headers.get(
            "content-type"
        )

        raw_data["security_headers"] = {
            "hsts": final_headers.get(
                "strict-transport-security"
            ),
            "csp": final_headers.get(
                "content-security-policy"
            ),
        }

        content_type = raw_data["content_type"] or ""

        if (
            "text/html" in content_type.lower()
            or "application/xhtml+xml" in content_type.lower()
        ):
            try:
                html = final_body.decode(final_encoding, errors="replace")
            except (LookupError, UnicodeError, ValueError):
                errors.append("Yanıt karakter kodlaması geçersiz.")
                html = ""

            soup = BeautifulSoup(html, "html.parser")

            if soup.title:
                raw_data["page_title"] = soup.title.get_text(
                    strip=True
                )

    # Pydantic ile Behavior verilerini doğrula.
    validated_raw_data = BehaviorRawData.model_validate(
        raw_data
    ).model_dump(by_alias=True)

    # Veri toplama durumunu belirle.
    if final_status is not None:
        status = "partial" if errors else "success"
    elif redirect_chain:
        status = "partial"
    else:
        status = "failed"

    error_message = "; ".join(errors) if errors else None

    # Ekibin ortak kayıt standardını oluştur.
    record = CollectionEnvelope(
        assessment_id=assessment_id,
        module=MODULE_NAME,
        target=target.original,
        sources=["http_observation"] if final_status is not None or redirect_chain else [],
        collection_status=status,
        raw_data=validated_raw_data,
        error=error_message,
    ).model_dump()

    return record


def save_json(
    record: dict,
    folder: Union[str, Path] = "data/behavior",
) -> Path:
    """Kaydı doğrular ve ortak JSON kayıt sistemine yazar."""

    return save_record(record, folder)


__all__ = [
    "collect",
    "save_json",
]
