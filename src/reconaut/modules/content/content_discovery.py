"""Directory/file content discovery via gobuster (adapter-backed, active)."""

from __future__ import annotations

from reconaut.adapters.gobuster import GobusterAdapter
from reconaut.core.context import ScanContext
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native.wordlists import ensure_default_wordlist

#: Cap on how many web roots to brute-force (gobuster is expensive per target).
MAX_TARGETS = 5


@register
class ContentDiscoveryModule(Module):
    name = "content-discovery"
    phase = Phase.CONTENT_DISCOVERY
    tool_name = "gobuster"
    required_tool = "gobuster"
    description = "Directory and file discovery with gobuster (uses a bundled wordlist by default)."

    def applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.result.web_assets)

    async def run(self, ctx: ScanContext) -> int:
        wordlist = (
            str(ctx.config.wordlist) if ctx.config.wordlist else str(ensure_default_wordlist())
        )
        adapter = GobusterAdapter(timeout=ctx.config.tool_timeout)
        count = 0
        for url in list(ctx.result.web_assets)[:MAX_TARGETS]:
            entries = await adapter.dir_scan(url, wordlist)
            for entry in entries:
                ctx.add_url(url.rstrip("/") + entry.path, source=self.name, status=entry.status)
            count += len(entries)
            self.log.info("gobuster %s: %d paths", url, len(entries))
        return count
