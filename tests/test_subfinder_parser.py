"""Tests for the subfinder output parser."""

from __future__ import annotations

from reconaut.adapters.subfinder import parse_subfinder


def test_parses_plain_silent_output() -> None:
    output = "www.example.com\napi.example.com\n\ndev.example.com\n"
    assert parse_subfinder(output) == ["www.example.com", "api.example.com", "dev.example.com"]


def test_parses_json_lines() -> None:
    output = '{"host":"a.example.com","source":"crtsh"}\n{"host":"b.example.com"}\n'
    assert parse_subfinder(output) == ["a.example.com", "b.example.com"]


def test_empty_output() -> None:
    assert parse_subfinder("") == []
