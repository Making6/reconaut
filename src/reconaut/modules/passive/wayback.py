"""Historical-URL discovery via the Wayback Machine (native, passive)."""

from __future__ import annotations

from urllib.parse import urlparse

from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import http, wayback


@register
class WaybackModule(Module):
    name = "wayback-urls"
    phase = Phase.PASSIVE_OSINT
    superseded_by = ("gau",)
    description = "Historical URLs (and the subdomains they reveal) from the Wayback Machine."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        async with http.make_client(ctx.config.http_timeout) as client:
            urls = await wayback.fetch_urls(client, ctx.target.host, limit=2000)
        for url in urls:
            ctx.add_url(url, source=self.name)
            host = urlparse(url).hostname
            if host and host.endswith(ctx.target.host):
                ctx.add_subdomain(host, source=self.name)
        self.log.info("Wayback: %d URLs for %s", len(urls), ctx.target.host)
        return len(urls)
