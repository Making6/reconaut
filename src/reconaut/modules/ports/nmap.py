"""Port and service/version scanning via nmap (adapter-backed).

When nmap is installed it supersedes the native TCP connect scanner, adding
service and version detection.
"""

from __future__ import annotations

from reconaut.adapters.nmap import NmapAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import Port, PortState, TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module


def _ports_args(spec: str) -> list[str]:
    normalized = spec.strip().lower()
    if normalized == "top-100":
        return ["--top-ports", "100"]
    if normalized in ("top-1000", "top1000"):
        return ["--top-ports", "1000"]
    return ["-p", spec]


@register
class NmapModule(Module):
    name = "nmap"
    phase = Phase.PORT_SCAN
    tool_name = "nmap"
    required_tool = "nmap"
    description = "Port scan with service and version detection (nmap -sV)."

    async def run(self, ctx: ScanContext) -> int:
        ips = {host.ip for host in ctx.result.hosts.values()}
        if not ips and ctx.target.type in (TargetType.IP, TargetType.DOMAIN, TargetType.URL):
            ips.add(ctx.target.host)
        if not ips:
            return 0

        adapter = NmapAdapter(timeout=ctx.config.tool_timeout)
        ports_args = _ports_args(ctx.config.ports)
        total = 0
        for ip in sorted(ips):
            for nmap_host in await adapter.scan(ip, ports_args):
                for nmap_port in nmap_host.ports:
                    ctx.add_port(
                        ip,
                        Port(
                            number=nmap_port.port,
                            protocol=nmap_port.protocol,
                            state=PortState.OPEN,
                            service=nmap_port.service,
                            product=nmap_port.product,
                            version=nmap_port.version,
                        ),
                        source=self.name,
                    )
                    total += 1
                if nmap_host.hostnames:
                    ctx.add_host(ip, hostnames=set(nmap_host.hostnames), source=self.name)
            self.log.info("nmap %s: %d open ports", ip, total)
        return total
