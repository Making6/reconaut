"""Tests for the nmap XML parser."""

from __future__ import annotations

from pathlib import Path

from reconaut.adapters.nmap import parse_nmap_xml

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_open_ports_with_services() -> None:
    hosts = parse_nmap_xml((FIXTURES / "nmap_scanme.xml").read_text(encoding="utf-8"))
    assert len(hosts) == 1
    host = hosts[0]
    assert host.address == "45.33.32.156"
    assert "scanme.nmap.org" in host.hostnames

    ports = {p.port: p for p in host.ports}
    # The closed port 9929 must be excluded; only open ports are kept.
    assert set(ports) == {22, 80}
    assert ports[22].service == "ssh"
    assert ports[22].product == "OpenSSH"
    assert ports[80].service == "http"
    assert ports[80].product == "Apache httpd"


def test_handles_empty_and_invalid_xml() -> None:
    assert parse_nmap_xml("") == []
    assert parse_nmap_xml("this is not xml") == []
