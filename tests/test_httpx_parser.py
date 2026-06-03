"""Tests for the httpx JSONL parser."""

from __future__ import annotations

from pathlib import Path

from reconaut.adapters.httpx_pd import parse_httpx

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_jsonl_and_skips_garbage() -> None:
    results = parse_httpx((FIXTURES / "httpx.jsonl").read_text(encoding="utf-8"))
    # The trailing non-JSON line must be ignored.
    assert len(results) == 2

    first = results[0]
    assert first.url == "https://www.example.com"
    assert first.status_code == 200
    assert first.title == "Example Domain"
    assert first.webserver == "nginx"
    assert first.technologies == ["Nginx", "PHP"]
    assert first.ip == "93.184.216.34"

    assert results[1].status_code == 403


def test_empty() -> None:
    assert parse_httpx("") == []
