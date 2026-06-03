"""Tests for target parsing/normalisation."""

from __future__ import annotations

from reconaut.core.models import Target, TargetType


def test_domain_is_lowercased() -> None:
    target = Target.parse("Example.COM")
    assert target.type is TargetType.DOMAIN
    assert target.host == "example.com"
    assert target.url is None


def test_url_keeps_full_url_and_extracts_host() -> None:
    target = Target.parse("https://sub.Example.com/path?q=1")
    assert target.type is TargetType.URL
    assert target.host == "sub.example.com"
    assert target.url == "https://sub.Example.com/path?q=1"


def test_ipv4_address() -> None:
    target = Target.parse("192.168.1.10")
    assert target.type is TargetType.IP
    assert target.host == "192.168.1.10"


def test_cidr_range() -> None:
    target = Target.parse("10.0.0.0/24")
    assert target.type is TargetType.CIDR
    assert target.host == "10.0.0.0/24"
