"""Adapter for amass — in-depth attack-surface mapping (OWASP)."""

from __future__ import annotations

import re

from reconaut.adapters.base import ToolAdapter

_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?\.[a-z]{2,}$", re.IGNORECASE)


def parse_amass(stdout: str) -> list[str]:
    """Parse amass ``enum -silent`` output (one hostname per line)."""
    hosts: list[str] = []
    for raw in stdout.splitlines():
        token = raw.strip().lower()
        if _HOSTNAME.match(token):
            hosts.append(token)
    return hosts


class AmassAdapter(ToolAdapter):
    binary = "amass"

    async def enumerate(self, domain: str) -> list[str]:
        result = await self.exec(["enum", "-passive", "-d", domain, "-silent"])
        return parse_amass(result.stdout)
