"""Known-URL discovery via gau (adapter-backed, passive).

gau aggregates Wayback, Common Crawl, OTX and URLScan, so it supersedes the native
Wayback module when installed.
"""

from __future__ import annotations

from urllib.parse import urlparse

from reconaut.adapters.gau import GauAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module


@register
class GauModule(Module):
    name = "gau"
    phase = Phase.PASSIVE_OSINT
    tool_name = "gau"
    required_tool = "gau"
    description = "Known URLs from Wayback, Common Crawl, OTX and URLScan (gau)."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        urls = await GauAdapter(timeout=ctx.config.tool_timeout).fetch(ctx.target.host)
        for url in urls:
            ctx.add_url(url, source=self.name)
            host = urlparse(url).hostname
            if host and host.endswith(ctx.target.host):
                ctx.add_subdomain(host, source=self.name)
        self.log.info("gau: %d URLs", len(urls))
        return len(urls)
