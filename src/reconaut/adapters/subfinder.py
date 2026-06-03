"""Adapter for subfinder — fast passive subdomain enumeration."""

from __future__ import annotations

import json

from reconaut.adapters.base import ToolAdapter


def parse_subfinder(stdout: str) -> list[str]:
    """Parse subfinder output (plain ``-silent`` lines or ``-json`` lines)."""
    hosts: list[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            hosts.append(line)  # plain hostname (silent mode)
            continue
        if isinstance(obj, dict):
            host = obj.get("host")
            if host:
                hosts.append(str(host))
    return hosts


class SubfinderAdapter(ToolAdapter):
    binary = "subfinder"

    async def enumerate(self, domain: str) -> list[str]:
        result = await self.exec(["-d", domain, "-silent"])
        return parse_subfinder(result.stdout)
