"""Subdomain discovery from Certificate Transparency logs via crt.sh.

This is fully passive: it queries a public CT-log aggregator, never the target.
"""

from __future__ import annotations

import httpx

from reconaut.utils.logging import get_logger

_log = get_logger("native.crtsh")


async def fetch_subdomains(client: httpx.AsyncClient, domain: str) -> set[str]:
    """Return subdomains of ``domain`` seen in Certificate Transparency logs."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = await client.get(url, timeout=25.0)
    except httpx.HTTPError as exc:
        _log.debug("crt.sh request failed: %s", exc)
        return set()
    if resp.status_code != 200:
        return set()
    try:
        data = resp.json()
    except ValueError:
        return set()
    if not isinstance(data, list):
        return set()

    names: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for line in str(entry.get("name_value", "")).splitlines():
            name = line.strip().lower().lstrip("*.")
            if name and name.endswith(domain) and "@" not in name:
                names.add(name)
    return names
