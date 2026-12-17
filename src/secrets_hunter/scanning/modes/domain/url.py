import urllib.parse

from http import HTTPStatus


ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def normalize_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise TypeError("domain must be a string")

    domain = domain.strip()
    if not domain:
        raise ValueError("domain must not be empty")

    if "://" not in domain:
        domain = f"https://{domain}"

    parsed = urllib.parse.urlparse(domain)

    if parsed.scheme not in ALLOWED_URL_SCHEMES or not parsed.netloc:
        raise ValueError("domain must be an HTTP(S) URL or domain")

    path = parsed.path.rstrip("/")
    base_path = f"{path}/" if path else "/"

    return urllib.parse.urlunparse((
        parsed.scheme,
        parsed.netloc,
        base_path,
        "",
        "",
        ""
    ))


def is_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False

    return parsed.scheme in ALLOWED_URL_SCHEMES and bool(parsed.netloc)


def display_url(value: str) -> str:
    value = value.strip()
    absolute = "://" in value

    try:
        url = urllib.parse.urlsplit(
            value if absolute else f"//{value}"
        )
        if not url.hostname:
            return "HTTP source"
    except ValueError:
        return "HTTP source"

    cleaned = url._replace(
        netloc=url.netloc.rsplit("@", 1)[-1],
        query="",
        fragment=""
    ).geturl()

    return cleaned if absolute else cleaned.removeprefix("//")


def http_status_message(code: int) -> str:
    if code in HTTPStatus:
        return f"HTTP {code} {HTTPStatus(code).phrase}"
    return f"HTTP {code}"
