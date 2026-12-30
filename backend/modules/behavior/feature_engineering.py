"""Behavior temizlenmiş verilerinden analiz özellikleri üretme işlemleri."""

from typing import Any

from .normalization import BLOCKED_DESTINATION, BehaviorNormalizedData, normalize_behavior_data


def engineer_behavior_features(
    cleaned_data: dict[str, Any] | BehaviorNormalizedData,
) -> dict[str, Any]:
    """Temizlenmiş Behavior verilerinden analiz özellikleri hesaplar."""

    normalized = (
        cleaned_data
        if isinstance(cleaned_data, BehaviorNormalizedData)
        else normalize_behavior_data(cleaned_data)
    )
    status_code = normalized.status_code

    # HTTP durum kodunu sınıflandır.
    if status_code is None:
        http_status_class = None
        is_http_error = None
    else:
        http_status_class = f"{status_code // 100}xx"
        is_http_error = status_code >= 400

    # İçerik türünün HTML olup olmadığını belirle.
    content_type = normalized.content_type

    if content_type is None:
        is_html_content = None
        has_page_title = None
    else:
        is_html_content = content_type.media_type in {
            "text/html",
            "application/xhtml+xml",
        }

        has_page_title = (
            bool(normalized.page_title)
            if is_html_content
            else False
        )

    # Güvenlik başlıklarının varlığını kontrol et.
    headers = normalized.security_headers

    if status_code is None:
        has_hsts = None
        has_csp = None
        security_header_count = None
    else:
        if normalized.https_enabled is None:
            has_hsts = None
        else:
            has_hsts = bool(
                normalized.https_enabled
                and headers.hsts_max_age is not None
                and headers.hsts_max_age != "0"
            )
        has_csp = bool(headers.csp_header)

        security_header_count = (
            int(has_hsts) + int(has_csp)
            if has_hsts is not None
            else None
        )

    # Yönlendirme olup olmadığını belirle.
    redirect_count = normalized.redirect_count

    if status_code is None and redirect_count == 0:
        has_redirects = None
    else:
        has_redirects = redirect_count > 0

    if not normalized.redirect_chain:
        https_downgrade_hops = [] if status_code is not None else None
    else:
        https_downgrade_hops = [
            index
            for index, redirect in enumerate(normalized.redirect_chain)
            if redirect.source_url.startswith("https://")
            and redirect.destination_url.startswith("http://")
        ]
        if not https_downgrade_hops and any(
            hop.destination_url == BLOCKED_DESTINATION for hop in normalized.redirect_chain
        ):
            https_downgrade_hops = None
    has_https_downgrade = (
        None if https_downgrade_hops is None else bool(https_downgrade_hops)
    )

    # Özellikleri tek sözlükte döndür.
    return {
        "status_code": status_code,
        "http_status_class": http_status_class,
        "is_http_error": is_http_error,
        "response_time_seconds": normalized.response_time_seconds,
        "is_html_content": is_html_content,
        "has_page_title": has_page_title,
        "content_type": content_type.canonical if content_type else None,
        "content_type_media_type": content_type.media_type if content_type else None,
        "content_type_parameters": content_type.parameters if content_type else None,
        "page_title": normalized.page_title,
        "has_hsts": has_hsts,
        "has_csp": has_csp,
        "hsts_header": headers.hsts_header,
        "hsts_max_age": headers.hsts_max_age,
        "csp_header": headers.csp_header,
        "security_header_count": security_header_count,
        "has_redirects": has_redirects,
        "redirect_count": redirect_count,
        "has_https_downgrade": has_https_downgrade,
        "https_downgrade_hops": https_downgrade_hops,
        "uses_https": normalized.https_enabled,
    }
