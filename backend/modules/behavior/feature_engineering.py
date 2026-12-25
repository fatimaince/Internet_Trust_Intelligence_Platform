"""Behavior temizlenmiş verilerinden analiz özellikleri üretme işlemleri."""

from typing import Any


def _has_effective_hsts(value: str | None, https_enabled: bool | None) -> bool | None:
    """HSTS koruması yalnız HTTPS yanıtında ve pozitif max-age ile etkindir."""

    if https_enabled is None:
        return None
    if not https_enabled or not value:
        return False

    for directive in value.split(";"):
        name, separator, raw_age = directive.partition("=")
        if name.strip().lower() == "max-age":
            age = raw_age.strip()
            return bool(
                separator
                and age.isascii()
                and age.isdecimal()
            and any(digit != "0" for digit in age)
            )

    return False


def engineer_behavior_features(
    cleaned_data: dict[str, Any]
) -> dict[str, Any]:
    """Temizlenmiş Behavior verilerinden analiz özellikleri hesaplar."""

    status_code = cleaned_data["status_code"]

    # HTTP durum kodunu sınıflandır.
    if status_code is None:
        http_status_class = None
        is_http_error = None
    else:
        http_status_class = f"{status_code // 100}xx"
        is_http_error = status_code >= 400

    # İçerik türünün HTML olup olmadığını belirle.
    content_type = cleaned_data["content_type"]

    if content_type is None:
        is_html_content = None
        has_page_title = None
    else:
        media_type = content_type.split(";", 1)[0].strip().lower()

        is_html_content = media_type in {
            "text/html",
            "application/xhtml+xml",
        }

        has_page_title = (
            bool(cleaned_data["page_title"])
            if is_html_content
            else False
        )

    # Güvenlik başlıklarının varlığını kontrol et.
    headers = cleaned_data["security_headers"]

    if status_code is None:
        has_hsts = None
        has_csp = None
        security_header_count = None
    else:
        has_hsts = _has_effective_hsts(
            headers["hsts"],
            cleaned_data["https_enabled"],
        )
        has_csp = bool(headers["csp"])

        security_header_count = (
            int(has_hsts) + int(has_csp)
            if has_hsts is not None
            else None
        )

    # Yönlendirme olup olmadığını belirle.
    redirect_count = cleaned_data["redirect_count"]

    if status_code is None and redirect_count == 0:
        has_redirects = None
    else:
        has_redirects = redirect_count > 0

    # Özellikleri tek sözlükte döndür.
    return {
        "http_status_class": http_status_class,
        "is_http_error": is_http_error,
        "is_html_content": is_html_content,
        "has_page_title": has_page_title,
        "has_hsts": has_hsts,
        "has_csp": has_csp,
        "security_header_count": security_header_count,
        "has_redirects": has_redirects,
        "uses_https": cleaned_data["https_enabled"],
    }
