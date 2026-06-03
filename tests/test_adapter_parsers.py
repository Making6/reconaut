"""Parser tests for the stdout/JSONL-based tool adapters."""

from __future__ import annotations

from reconaut.adapters.amass import parse_amass
from reconaut.adapters.gau import parse_gau
from reconaut.adapters.gobuster import parse_gobuster
from reconaut.adapters.naabu import parse_naabu
from reconaut.adapters.nuclei import parse_nuclei


def test_nuclei_jsonl() -> None:
    out = (
        '{"template-id":"tech-detect","info":{"name":"Tech","severity":"info","tags":["tech"]},'
        '"matched-at":"https://x"}\n'
        '{"template-id":"CVE-2021-1","info":{"name":"Some CVE","severity":"HIGH"},'
        '"matched-at":"https://x/a"}\n'
        "garbage\n"
    )
    findings = parse_nuclei(out)
    assert len(findings) == 2
    assert findings[0].name == "Tech"
    assert findings[0].severity == "info"
    assert findings[0].tags == ["tech"]
    assert findings[1].severity == "high"  # normalised to lowercase
    assert findings[1].matched_at == "https://x/a"


def test_gobuster_lines() -> None:
    # Real gobuster 3.x output: a banner line, then bare words (no leading slash).
    out = (
        "[+] Url: https://example.com\n"
        "admin                (Status: 401) [Size: 2721]\n"
        ".git/config          (Status: 200) [Size: 157]\n"
        "nope\n"
    )
    entries = parse_gobuster(out)
    assert len(entries) == 2
    assert entries[0].path == "/admin"  # normalised to an absolute path
    assert entries[0].status == 401
    assert entries[1].path == "/.git/config"
    assert entries[1].size == 157


def test_naabu_json() -> None:
    out = '{"ip":"1.2.3.4","port":80,"host":"x"}\n{"ip":"1.2.3.4","port":443}\nnope\n'
    pairs = parse_naabu(out)
    assert ("1.2.3.4", 80) in pairs
    assert ("1.2.3.4", 443) in pairs
    assert len(pairs) == 2


def test_gau_urls() -> None:
    out = "https://x/a\nhttp://x/b\nnot-a-url\n"
    assert parse_gau(out) == ["https://x/a", "http://x/b"]


def test_amass_hostnames() -> None:
    out = "www.example.com\nAPI.example.com\nrandom text here\n10.0.0.1\n"
    hosts = parse_amass(out)
    assert "www.example.com" in hosts
    assert "api.example.com" in hosts
    assert "random text here" not in hosts
