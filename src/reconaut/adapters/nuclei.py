"""Adapter for nuclei — template-based vulnerability/exposure scanning."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from reconaut.adapters.base import ToolAdapter


@dataclass
class NucleiFinding:
    template_id: str
    name: str
    severity: str
    matched_at: str
    tags: list[str] = field(default_factory=list)


def parse_nuclei(stdout: str) -> list[NucleiFinding]:
    """Parse nuclei ``-jsonl`` output (one JSON finding per line)."""
    findings: list[NucleiFinding] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        raw_info = obj.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        tags = info.get("tags")
        findings.append(
            NucleiFinding(
                template_id=str(obj.get("template-id") or obj.get("templateID") or ""),
                name=str(info.get("name") or obj.get("template-id") or "nuclei finding"),
                severity=str(info.get("severity") or "info").lower(),
                matched_at=str(obj.get("matched-at") or obj.get("host") or ""),
                tags=[str(t) for t in tags] if isinstance(tags, list) else [],
            )
        )
    return findings


class NucleiAdapter(ToolAdapter):
    binary = "nuclei"

    async def scan(self, urls: list[str]) -> list[NucleiFinding]:
        if not urls:
            return []
        result = await self.exec(["-jsonl", "-silent", "-duc"], input_data="\n".join(urls))
        return parse_nuclei(result.stdout)
