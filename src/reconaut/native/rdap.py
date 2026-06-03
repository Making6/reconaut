"""Domain registration data via RDAP (the modern, JSON successor to WHOIS).

Uses the public rdap.org bootstrap, which redirects to the authoritative RDAP
server for the domain's TLD. Pure HTTP, cross-platform, no `whois` binary needed.
"""

from __future__ import annotations

from typing import Any

import httpx

from reconaut.utils.logging import get_logger

_log = get_logger("native.rdap")


async def lookup(client: httpx.AsyncClient, domain: str) -> dict[str, Any] | None:
    """Fetch the raw RDAP record for ``domain`` (or ``None`` on failure)."""
    try:
        resp = await client.get(f"https://rdap.org/domain/{domain}", timeout=20.0)
    except httpx.HTTPError as exc:
        _log.debug("RDAP request failed: %s", exc)
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _vcard_full_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3])
    return None


def summarize(data: dict[str, Any]) -> dict[str, str]:
    """Extract the interesting fields (registrar, dates, nameservers, status)."""
    summary: dict[str, str] = {}

    for event in data.get("events", []):
        action = event.get("eventAction")
        date = event.get("eventDate")
        if action and date:
            summary[f"event:{action}"] = str(date)

    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            name = _vcard_full_name(entity)
            if name:
                summary["registrar"] = name

    nameservers = [str(ns.get("ldhName", "")) for ns in data.get("nameservers", [])]
    nameservers = [ns for ns in nameservers if ns]
    if nameservers:
        summary["nameservers"] = ", ".join(nameservers)

    statuses = data.get("status", [])
    if statuses:
        summary["status"] = ", ".join(str(s) for s in statuses)

    return summary
