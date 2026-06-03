"""Adapter for httpx (ProjectDiscovery) — live-host probing and tech detection.

Named ``httpx_pd`` to avoid confusion with the ``httpx`` Python HTTP client library
that reconaut uses for its native probing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from reconaut.adapters.base import ToolAdapter


def _str_or_none(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


@dataclass
class HttpxResult:
    url: str
    status_code: int | None = None
    title: str | None = None
    webserver: str | None = None
    technologies: list[str] = field(default_factory=list)
    ip: str | None = None
    content_type: str | None = None


def parse_httpx(stdout: str) -> list[HttpxResult]:
    """Parse httpx JSONL output (one JSON object per probed host)."""
    results: list[HttpxResult] = []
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
        url = obj.get("url") or obj.get("input")
        if not url:
            continue
        addresses = obj.get("a")
        ip = str(addresses[0]) if isinstance(addresses, list) and addresses else None
        tech = obj.get("tech")
        technologies = [str(t) for t in tech] if isinstance(tech, list) else []
        status = obj.get("status_code")
        results.append(
            HttpxResult(
                url=str(url),
                status_code=status if isinstance(status, int) else None,
                title=_str_or_none(obj.get("title")),
                webserver=_str_or_none(obj.get("webserver")),
                technologies=technologies,
                ip=ip,
                content_type=_str_or_none(obj.get("content_type")),
            )
        )
    return results


class HttpxAdapter(ToolAdapter):
    binary = "httpx"

    async def probe(self, hosts: list[str]) -> list[HttpxResult]:
        if not hosts:
            return []
        args = [
            "-json",
            "-silent",
            "-no-color",
            "-title",
            "-status-code",
            "-tech-detect",
            "-web-server",
            "-ip",
        ]
        result = await self.exec(args, input_data="\n".join(hosts))
        return parse_httpx(result.stdout)
