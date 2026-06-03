"""Probe candidate hosts for live HTTP/HTTPS services (native, active)."""

from __future__ import annotations

import asyncio

from reconaut.core.context import ScanContext
from reconaut.core.models import WebAsset
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import http

#: Cap on how many hosts to probe in one run.
MAX_HOSTS = 300


@register
class HttpProbeModule(Module):
    name = "http-probe"
    phase = Phase.HOST_DISCOVERY
    superseded_by = ("httpx",)
    description = "Probe the apex and subdomains for live HTTP/HTTPS services (native)."

    async def run(self, ctx: ScanContext) -> int:
        names: set[str] = set(ctx.result.subdomains)
        names.add(ctx.target.host)
        candidates = sorted(names)[:MAX_HOSTS]
        if len(names) > MAX_HOSTS:
            self.log.info("Probing first %d of %d hosts", MAX_HOSTS, len(names))

        semaphore = asyncio.Semaphore(ctx.config.concurrency)
        async with http.make_client(ctx.config.http_timeout) as client:

            async def probe_host(name: str) -> None:
                async with semaphore:
                    for scheme in ("https", "http"):
                        result = await http.probe(client, f"{scheme}://{name}")
                        if not result.alive:
                            continue
                        ip = None
                        subdomain = ctx.result.subdomains.get(name)
                        if subdomain and subdomain.addresses:
                            ip = sorted(subdomain.addresses)[0]
                        ctx.add_web_asset(
                            WebAsset(
                                url=result.final_url or f"{scheme}://{name}",
                                status_code=result.status_code,
                                title=result.title,
                                server=result.server,
                                content_type=result.content_type,
                                headers=result.headers,
                                ip=ip,
                                sources={self.name},
                            )
                        )
                        break  # one live scheme per host is enough

            await asyncio.gather(*(probe_host(name) for name in candidates))
        self.log.info("Live web assets: %d", len(ctx.result.web_assets))
        return len(ctx.result.web_assets)
