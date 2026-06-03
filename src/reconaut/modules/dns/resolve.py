"""Resolve the apex and discovered subdomains to IP addresses (native)."""

from __future__ import annotations

import asyncio

from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import dns

#: Cap to keep resolution bounded when CT logs return very large subdomain sets.
MAX_NAMES = 750
_RESOLVE_CONCURRENCY = 50


@register
class ResolveModule(Module):
    name = "dns-resolve"
    phase = Phase.DNS
    description = "Resolve the apex and discovered subdomains to A/AAAA addresses."

    async def run(self, ctx: ScanContext) -> int:
        target = ctx.target
        if target.type is TargetType.IP:
            ctx.add_host(target.host, source=self.name)
            return 1
        if target.type is TargetType.CIDR:
            return 0

        names: set[str] = set(ctx.result.subdomains)
        names.add(target.host)
        capped = sorted(names)[:MAX_NAMES]
        if len(names) > MAX_NAMES:
            self.log.info("Resolving first %d of %d names", MAX_NAMES, len(names))

        semaphore = asyncio.Semaphore(_RESOLVE_CONCURRENCY)

        async def resolve_one(name: str) -> None:
            async with semaphore:
                addresses = await dns.resolve_addresses(name, ctx.config.dns_resolvers)
            for ip in addresses:
                ctx.add_host(ip, hostnames={name}, source=self.name)
            subdomain = ctx.result.subdomains.get(name)
            if subdomain is not None and addresses:
                subdomain.addresses.update(addresses)
                subdomain.resolved = True

        await asyncio.gather(*(resolve_one(name) for name in capped))
        self.log.info("Resolved %d names -> %d hosts", len(capped), len(ctx.result.hosts))
        return len(ctx.result.hosts)
