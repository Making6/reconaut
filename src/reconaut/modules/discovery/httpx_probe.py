"""Live-host discovery and tech fingerprinting via httpx (adapter-backed).

When httpx is installed it supersedes the native HTTP probe, adding technology
detection and richer metadata.
"""

from __future__ import annotations

from reconaut.adapters.httpx_pd import HttpxAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import Technology, WebAsset
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module

MAX_HOSTS = 2000


@register
class HttpxModule(Module):
    name = "httpx"
    phase = Phase.HOST_DISCOVERY
    tool_name = "httpx"
    required_tool = "httpx"
    description = "Live-host discovery and technology fingerprinting with httpx."

    async def run(self, ctx: ScanContext) -> int:
        names = sorted(set(ctx.result.subdomains) | {ctx.target.host})[:MAX_HOSTS]
        results = await HttpxAdapter(timeout=ctx.config.tool_timeout).probe(names)
        for row in results:
            technologies = [Technology(name=t, sources={self.name}) for t in row.technologies]
            ctx.add_web_asset(
                WebAsset(
                    url=row.url,
                    status_code=row.status_code,
                    title=row.title,
                    server=row.webserver,
                    content_type=row.content_type,
                    technologies=technologies,
                    ip=row.ip,
                    sources={self.name},
                )
            )
        self.log.info("httpx: %d live web assets", len(results))
        return len(results)
