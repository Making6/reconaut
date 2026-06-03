"""Adapter for nmap — the reference port and service/version scanner.

nmap is driven with XML output on stdout (``-oX -``) and parsed into typed records.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from reconaut.adapters.base import ToolAdapter


@dataclass
class NmapPort:
    port: int
    protocol: str
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None


@dataclass
class NmapHost:
    address: str
    hostnames: list[str] = field(default_factory=list)
    ports: list[NmapPort] = field(default_factory=list)


def parse_nmap_xml(xml_text: str) -> list[NmapHost]:
    """Parse nmap XML output into open-port records, ignoring closed/filtered ports."""
    if not xml_text.strip():
        return []
    try:
        # nmap output is trusted (we invoked it ourselves), not attacker-controlled.
        root = ET.fromstring(xml_text)  # noqa: S314
    except ET.ParseError:
        return []

    hosts: list[NmapHost] = []
    for host_el in root.findall("host"):
        address: str | None = None
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                address = addr_el.get("addr")
                break
        if address is None:
            continue

        host = NmapHost(address=address)
        for hostname_el in host_el.findall("hostnames/hostname"):
            name = hostname_el.get("name")
            if name:
                host.hostnames.append(name)

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            portid = port_el.get("portid")
            if portid is None:
                continue
            service_el = port_el.find("service")
            host.ports.append(
                NmapPort(
                    port=int(portid),
                    protocol=port_el.get("protocol", "tcp"),
                    state="open",
                    service=service_el.get("name") if service_el is not None else None,
                    product=service_el.get("product") if service_el is not None else None,
                    version=service_el.get("version") if service_el is not None else None,
                )
            )
        hosts.append(host)
    return hosts


class NmapAdapter(ToolAdapter):
    binary = "nmap"

    async def scan(self, target: str, ports_args: list[str]) -> list[NmapHost]:
        args = ["-oX", "-", "-Pn", "-sV", *ports_args, target]
        result = await self.exec(args)
        return parse_nmap_xml(result.stdout)
