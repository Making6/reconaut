"""Pure-Python async HTTP probing and a shared client factory.

Used both for OSINT calls to third-party APIs (crt.sh, RDAP, Wayback) and for
probing the target's own web endpoints during live-host discovery.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from reconaut.utils.logging import get_logger

_log = get_logger("native.http")

USER_AGENT = "reconaut/0.1 (+https://github.com/Making6/reconaut)"
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

#: Response headers reconaut treats as security-relevant (lower-cased).
SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass
class HttpResult:
    """Outcome of probing a single URL."""

    url: str
    final_url: str | None = None
    status_code: int | None = None
    title: str | None = None
    server: str | None = None
    content_type: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None

    @property
    def alive(self) -> bool:
        return self.status_code is not None


def make_client(timeout: float = 10.0, *, follow_redirects: bool = True) -> httpx.AsyncClient:
    """Create an AsyncClient tuned for recon.

    TLS verification is disabled because targets frequently serve self-signed or
    expired certificates that we still want to fingerprint rather than error on.
    """
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        headers={"User-Agent": USER_AGENT},
        verify=False,  # noqa: S501 - recon must probe hosts with invalid/self-signed certs
        limits=httpx.Limits(max_connections=50),
    )


def _extract_title(text: str) -> str | None:
    match = _TITLE_RE.search(text)
    if match is None:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:200] or None


async def probe(client: httpx.AsyncClient, url: str) -> HttpResult:
    """GET ``url`` and summarise the response (status, title, server, headers)."""
    try:
        resp = await client.get(url)
    except httpx.HTTPError as exc:
        return HttpResult(url=url, error=str(exc))

    headers = {key.lower(): value for key, value in resp.headers.items()}
    content_type = headers.get("content-type", "")
    title: str | None = None
    if "html" in content_type.lower():
        try:
            title = _extract_title(resp.text)
        except (UnicodeDecodeError, httpx.HTTPError):
            title = None

    return HttpResult(
        url=url,
        final_url=str(resp.url),
        status_code=resp.status_code,
        title=title,
        server=headers.get("server"),
        content_type=content_type or None,
        headers=headers,
    )
