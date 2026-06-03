"""Adapter for naabu — fast port scanning (ProjectDiscovery)."""

from __future__ import annotations

import json

from reconaut.adapters.base import ToolAdapter


def parse_naabu(stdout: str) -> list[tuple[str, int]]:
    """Parse naabu ``-json`` output into ``(ip, port)`` pairs."""
    pairs: list[tuple[str, int]] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ip = obj.get("ip") or obj.get("host")
        port = obj.get("port")
        if ip and isinstance(port, int):
            pairs.append((str(ip), port))
    return pairs


class NaabuAdapter(ToolAdapter):
    binary = "naabu"

    async def scan(self, host: str, ports_args: list[str]) -> list[tuple[str, int]]:
        result = await self.exec(["-host", host, "-json", "-silent", *ports_args])
        return parse_naabu(result.stdout)
