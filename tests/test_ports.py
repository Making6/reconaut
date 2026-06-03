"""Tests for the port-spec parser."""

from __future__ import annotations

from reconaut.native.ports import TOP_100_TCP, parse_ports


def test_named_top_100() -> None:
    assert parse_ports("top-100") == list(TOP_100_TCP)


def test_explicit_list() -> None:
    assert parse_ports("80,443,8080") == [80, 443, 8080]


def test_range() -> None:
    assert parse_ports("80-82") == [80, 81, 82]


def test_mixed_and_sorted_unique() -> None:
    assert parse_ports("443,80-81,443") == [80, 81, 443]
