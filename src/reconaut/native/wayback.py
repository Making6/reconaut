"""Historical URL discovery from the Wayback Machine CDX API (passive)."""

from __future__ import annotations

import httpx

from reconaut.utils.logging import get_logger

_log = get_logger("native.wayback")


async def fetch_urls(client: httpx.AsyncClient, domain: str, *, limit: int = 1000) -> set[str]:
    """Return up to ``limit`` distinct URLs archived for ``domain`` and its subdomains."""
    url = (
        "http://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit={limit}"
    )
    try:
        resp = await client.get(url, timeout=25.0)
    except httpx.HTTPError as exc:
        _log.debug("Wayback request failed: %s", exc)
        return set()
    if resp.status_code != 200:
        return set()
    try:
        data = resp.json()
    except ValueError:
        return set()
    if not isinstance(data, list) or not data:
        return set()

    urls: set[str] = set()
    for row in data[1:]:  # row 0 is the column header
        if isinstance(row, list) and row:
            urls.add(str(row[0]))
        elif isinstance(row, str):
            urls.add(row)
    return urls
