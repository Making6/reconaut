"""Tests for the sslscan XML parser."""

from __future__ import annotations

from pathlib import Path

from reconaut.adapters.sslscan import parse_sslscan_xml

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_protocols_ciphers_and_certificate() -> None:
    result = parse_sslscan_xml((FIXTURES / "sslscan.xml").read_text(encoding="utf-8"))
    assert result is not None
    assert result.host == "example.com"
    assert result.port == 443

    assert result.protocols["SSLv3"] is False
    assert result.protocols["TLSv1.0"] is False
    assert result.protocols["TLSv1.2"] is True
    assert result.protocols["TLSv1.3"] is True

    assert len(result.ciphers) == 2
    assert result.ciphers[0].name == "TLS_AES_256_GCM_SHA384"

    assert result.subject == "example.com"
    assert "DigiCert" in (result.issuer or "")
    assert result.key_type == "RSA"
    assert result.key_bits == 2048
    assert result.signature_algorithm == "sha256WithRSAEncryption"


def test_handles_empty_and_invalid() -> None:
    assert parse_sslscan_xml("") is None
    assert parse_sslscan_xml("<nope/>") is None
