"""Adapter for gau (GetAllUrls) — fetch known URLs from multiple archive sources."""

from __future__ import annotations

from reconaut.adapters.base import ToolAdapter


def parse_gau(stdout: str) -> list[str]:
    """Parse gau output (one URL per line)."""
    return [
        line.strip()
        for line in stdout.splitlines()
        if line.strip().startswith(("http://", "https://"))
    ]


class GauAdapter(ToolAdapter):
    binary = "gau"

    async def fetch(self, domain: str) -> list[str]:
        result = await self.exec([domain])
        return parse_gau(result.stdout)
