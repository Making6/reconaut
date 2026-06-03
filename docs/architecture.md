# Architecture

reconaut is organised in layers so that *what* to discover (modules) is decoupled from *how*
(native Python vs. external tools), and from *how to present it* (reporters).

```mermaid
flowchart TD
    CLI["CLI · Typer + Rich"] --> ENG["Engine<br/>async orchestrator"]
    ENG --> REG["Module registry<br/>(auto-discovery)"]
    ENG --> CTX["ScanContext<br/>(shared, typed state)"]
    REG --> MOD["Modules · one per recon step"]
    MOD --> NAT["Native layer<br/>pure Python, no binary"]
    MOD --> ADP["Adapters<br/>wrap external tools"]
    ADP --> PROC["async subprocess runner"]
    ENG --> REP["Reporters · JSON / Markdown / HTML"]
    CTX --> REP
```

## Packages

| Package | Responsibility |
|---|---|
| `reconaut.core` | Domain models (`models.py`), pipeline `phases`, the `engine`, the `ScanContext`, and the module `registry`. |
| `reconaut.native` | Pure-Python recon primitives (crt.sh, RDAP, DNS, HTTP probe, TLS, TCP scan, Wayback) — **no external binary required**. |
| `reconaut.adapters` | Thin async wrappers around external tools. Each exposes a pure `parse_*` function (unit-tested) plus a runner. |
| `reconaut.modules` | One recon step per module, grouped by phase. Modules self-register and enrich the `ScanContext`. |
| `reconaut.reporting` | Format renderers (`json`, `md`, `html`) selected by key. |
| `reconaut.utils` | Logging, the startup banner, and external-tool detection. |

## The pipeline

The engine runs phases in a fixed order; **active** phases (which contact the target directly) are
skipped unless the operator passes `--active`.

| Phase | Active? | Feeds the next phase with… |
|---|---|---|
| `passive_osint` | no | subdomains, URLs, registration data |
| `dns` | no | resolved IPs / hosts |
| `host_discovery` | yes | live web assets |
| `port_scan` | yes | open ports / services |
| `tls` | yes | certificates, protocols, ciphers |
| `web_fingerprint` | yes | technologies, security findings |
| `content_discovery` | yes | discovered URLs/paths |
| `screenshot` | yes | screenshots |
| `vuln` | yes (opt-in) | findings |
| `reporting` | n/a | JSON / Markdown / HTML |

Within a phase, modules run concurrently under an `asyncio.Semaphore` bounded by
`config.concurrency`. Because mutations to `ScanContext` are plain (non-awaiting) operations, they
are atomic under the single-threaded event loop — no locks needed.

## Native vs. adapters, and "supersession"

Every capability has a pure-Python implementation, so reconaut is useful with zero tooling. When a
stronger external tool is installed, the corresponding adapter-backed module **supersedes** the
native one so exactly one implementation runs:

- `Module.required_tool` — an adapter module is disabled unless that tool is on `PATH`.
- `Module.superseded_by` — a native module steps aside when any of those tools is present.

Examples: `nmap`/`naabu` supersede the native `tcp-scan`; `httpx` supersedes the native
`http-probe`; `sslscan` supersedes native `tls-inspect`; `gau` supersedes the native Wayback module.

## Data model

All layers speak in `pydantic` models (`reconaut/core/models.py`), so data is validated as it flows
and serialises losslessly to JSON. The central object is `ScanResult`, which aggregates
`Subdomain`, `Host`/`Port`, `WebAsset`, `TLSInfo`, `UrlAsset`, `Email`, `Finding`, `DNSRecord`,
per-module `ModuleRun` records, and a `registration` (WHOIS/RDAP) summary.

## Extending reconaut

**Add a module** — drop a file under `src/reconaut/modules/<phase>/`; it is auto-discovered:

```python
from reconaut.core.context import ScanContext
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module

@register
class MyModule(Module):
    name = "my-module"
    phase = Phase.PASSIVE_OSINT
    description = "What it does."

    async def run(self, ctx: ScanContext) -> int:
        ctx.add_subdomain("found.example.com", source=self.name)
        return 1  # number of items found
```

**Add a tool adapter** — wrap the binary and keep parsing in a pure function so it can be tested:

```python
from reconaut.adapters.base import ToolAdapter

def parse_mytool(stdout: str) -> list[str]:
    return [line.strip() for line in stdout.splitlines() if line.strip()]

class MyToolAdapter(ToolAdapter):
    binary = "mytool"

    async def enumerate(self, domain: str) -> list[str]:
        result = await self.exec(["-d", domain, "-silent"])
        return parse_mytool(result.stdout)
```

Then a module sets `required_tool = "mytool"` (and, if it replaces a native module, set that native
module's `superseded_by`). Register the tool in `reconaut/utils/tools.py` so `check-tools` knows it.

**Add a report format** — subclass `Reporter`, decorate with `@register_reporter("xyz")`, and import
it from `reconaut/reporting/__init__.py`.
