"""Adapter for sslscan — enumerate supported TLS protocols, ciphers and certificate."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from reconaut.adapters.base import ToolAdapter


@dataclass
class SslscanCipher:
    protocol: str
    name: str
    bits: int | None = None


@dataclass
class SslscanResult:
    host: str = ""
    port: int = 443
    protocols: dict[str, bool] = field(default_factory=dict)
    ciphers: list[SslscanCipher] = field(default_factory=list)
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    signature_algorithm: str | None = None
    key_type: str | None = None
    key_bits: int | None = None


def _text(element: ET.Element | None) -> str | None:
    if element is None or element.text is None:
        return None
    return element.text.strip() or None


def _int(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None


def parse_sslscan_xml(xml_text: str) -> SslscanResult | None:
    """Parse sslscan ``--xml=-`` output into a typed result (or ``None`` if empty)."""
    if not xml_text.strip():
        return None
    try:
        # sslscan output is trusted (we invoked it ourselves), not attacker-controlled.
        root = ET.fromstring(xml_text)  # noqa: S314
    except ET.ParseError:
        return None

    test = root.find(".//ssltest")
    if test is None:
        return None

    result = SslscanResult(host=test.get("host", ""), port=_int(test.get("port")) or 443)

    for proto in test.findall("protocol"):
        family = "SSLv" if proto.get("type") == "ssl" else "TLSv"
        result.protocols[f"{family}{proto.get('version', '')}"] = proto.get("enabled") == "1"

    for cipher in test.findall("cipher"):
        if cipher.get("status") not in ("preferred", "accepted"):
            continue
        result.ciphers.append(
            SslscanCipher(
                protocol=cipher.get("sslversion", ""),
                name=cipher.get("cipher", ""),
                bits=_int(cipher.get("bits")),
            )
        )

    cert = root.find(".//certificate")
    if cert is not None:
        result.subject = _text(cert.find("subject"))
        result.issuer = _text(cert.find("issuer"))
        result.not_before = _text(cert.find("not-valid-before"))
        result.not_after = _text(cert.find("not-valid-after"))
        result.signature_algorithm = _text(cert.find("signature-algorithm"))
        pk = cert.find("pk")
        if pk is not None:
            result.key_type = pk.get("type")
            result.key_bits = _int(pk.get("bits"))
    return result


class SslscanAdapter(ToolAdapter):
    binary = "sslscan"

    async def scan(self, host: str, port: int = 443) -> SslscanResult | None:
        result = await self.exec(["--no-colour", "--xml=-", f"{host}:{port}"])
        return parse_sslscan_xml(result.stdout)
