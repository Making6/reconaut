"""Native async TCP connect scan of common ports (active)."""

from __future__ import annotations

from reconaut.core.context import ScanContext
from reconaut.core.models import Port, PortState, TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import portscan
from reconaut.native.ports import parse_ports

#: Minimal port -> service-name hints (the nmap adapter does real service detection).
_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
}


@register
class TcpScanModule(Module):
    name = "tcp-scan"
    phase = Phase.PORT_SCAN
    superseded_by = ("nmap", "naabu")
    description = "Native async TCP connect scan of common ports."

    async def run(self, ctx: ScanContext) -> int:
        ips = {host.ip for host in ctx.result.hosts.values()}
        if ctx.target.type is TargetType.IP:
            ips.add(ctx.target.host)
        if not ips:
            self.log.info("No resolved IPs available to scan")
            return 0

        ports = parse_ports(ctx.config.ports)
        total_open = 0
        for ip in sorted(ips):
            open_ports = await portscan.scan(ip, ports, timeout=2.0, concurrency=300)
            for port in open_ports:
                ctx.add_port(
                    ip,
                    Port(number=port, state=PortState.OPEN, service=_SERVICES.get(port)),
                    source=self.name,
                )
            total_open += len(open_ports)
            self.log.info("%s: %d/%d ports open", ip, len(open_ports), len(ports))
        return total_open
