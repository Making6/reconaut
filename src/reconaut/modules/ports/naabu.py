"""Fast port discovery via naabu (adapter-backed).

naabu is fast but does no service detection, so nmap supersedes it when both exist.
"""

from __future__ import annotations

from reconaut.adapters.naabu import NaabuAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import Port, PortState, TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module


def _ports_args(spec: str) -> list[str]:
    normalized = spec.strip().lower()
    if normalized == "top-100":
        return ["-top-ports", "100"]
    if normalized in ("top-1000", "top1000"):
        return ["-top-ports", "1000"]
    return ["-p", spec]


@register
class NaabuModule(Module):
    name = "naabu"
    phase = Phase.PORT_SCAN
    tool_name = "naabu"
    required_tool = "naabu"
    superseded_by = ("nmap",)
    description = "Fast SYN/CONNECT port discovery with naabu."

    async def run(self, ctx: ScanContext) -> int:
        ips = {host.ip for host in ctx.result.hosts.values()}
        if ctx.target.type is TargetType.IP:
            ips.add(ctx.target.host)
        if not ips:
            return 0

        adapter = NaabuAdapter(timeout=ctx.config.tool_timeout)
        ports_args = _ports_args(ctx.config.ports)
        total = 0
        for ip in sorted(ips):
            for found_ip, port in await adapter.scan(ip, ports_args):
                ctx.add_port(found_ip, Port(number=port, state=PortState.OPEN), source=self.name)
                total += 1
        return total
