"""Adapter for gobuster — directory/file brute-forcing."""

from __future__ import annotations

import re
from dataclasses import dataclass

from reconaut.adapters.base import ToolAdapter

# Matches a gobuster dir result line, e.g. ".git/config  (Status: 200) [Size: 157]".
# gobuster 3.x prints the bare word (no leading slash), so we don't require one here.
_LINE = re.compile(
    r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d+)\)(?:\s*\[Size:\s*(?P<size>\d+)\])?"
)


@dataclass
class GobusterEntry:
    path: str
    status: int
    size: int | None = None


def parse_gobuster(stdout: str) -> list[GobusterEntry]:
    """Parse gobuster ``dir -q`` output lines."""
    entries: list[GobusterEntry] = []
    for raw in stdout.splitlines():
        match = _LINE.match(raw.strip())
        if match is None:
            continue
        # gobuster 3.x prints the bare word; normalise it to an absolute path.
        path = match.group("path")
        if not path.startswith("/"):
            path = "/" + path
        size = match.group("size")
        entries.append(
            GobusterEntry(
                path=path,
                status=int(match.group("status")),
                size=int(size) if size else None,
            )
        )
    return entries


class GobusterAdapter(ToolAdapter):
    binary = "gobuster"

    async def dir_scan(self, url: str, wordlist: str) -> list[GobusterEntry]:
        args = ["dir", "-u", url, "-w", wordlist, "-q", "-t", "40", "--no-error"]
        result = await self.exec(args)
        return parse_gobuster(result.stdout)
