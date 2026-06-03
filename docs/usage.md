# Usage

## Commands

| Command | Purpose |
|---|---|
| `reconaut scan TARGET` | Run a reconnaissance scan. |
| `reconaut check-tools` | Show which external tools are installed and how to install the rest. |
| `reconaut list-modules` | List the recon modules in this build. |
| `reconaut list-profiles` | Show the built-in scan profiles. |
| `reconaut --version` | Print the version. |

`TARGET` may be a domain (`example.com`), URL (`https://example.com/app`), IP (`192.0.2.10`) or
CIDR (`192.0.2.0/24`); it is classified automatically.

## Global options (before the command)

| Option | Description |
|---|---|
| `-v`, `--verbose` | Increase log verbosity (`-v` info, `-vv` debug). |
| `--no-banner` | Suppress the startup banner. |
| `--version` | Print version and exit. |

Like `git`/`docker`, global options precede the subcommand: `reconaut -v --no-banner scan example.com`.

## `scan` options

| Option | Default | Description |
|---|---|---|
| `-p`, `--profile` | `standard` | Scan profile (see below). |
| `--active` / `--passive` | `--passive` | Enable phases that contact the target directly. |
| `-y`, `--yes` | off | Confirm authorization for active scans non-interactively. |
| `-o`, `--output` | `output` | Output directory for reports. |
| `-f`, `--format` | `json md html` | Report format(s); repeatable. |
| `-c`, `--concurrency` | `10` | Max modules running concurrently. |
| `--config` | — | Path to a YAML overrides file. |

## Profiles

| Profile | Phases enabled |
|---|---|
| `passive` | passive OSINT, DNS |
| `standard` *(default)* | passive OSINT, DNS, live hosts, TLS, web fingerprint |
| `web` | standard + content discovery, no port scan (great for single web apps / labs) |
| `full` | everything except vulnerability templates |
| `full-vuln` | everything, including `nuclei` |

`active` is **never** turned on by a profile — only the `--active` flag does that, so authorization
stays an explicit decision regardless of profile.

## Configuration file

Anything in a profile can be overridden with `--config some.yaml` (CLI flags still win). See
[`config/reconaut.example.yaml`](../config/reconaut.example.yaml) for every field. Common ones:

```yaml
enabled_phases: [passive_osint, dns, host_discovery, tls, web_fingerprint, reporting]
concurrency: 10
tool_timeout: 300        # seconds per external-tool invocation
http_timeout: 10.0       # seconds per native HTTP request
dns_resolvers: [1.1.1.1, 8.8.8.8]
ports: top-1000          # "top-100", "top-1000", or "80,443,8000-8100"
wordlist: wordlists/raft-medium-directories.txt   # for content discovery
formats: [json, md, html]
```

## API keys

Some sources need keys, read from the environment (never written to disk):

| Variable | Used by |
|---|---|
| `SHODAN_API_KEY` | Shodan |
| `VT_API_KEY` | VirusTotal |
| `SECURITYTRAILS_API_KEY` | SecurityTrails |

## Output

Each run writes to `output/<target>_<timestamp>/reconaut-report.{json,md,html}`. JSON is the
lossless machine format; Markdown renders on GitHub; HTML is a self-contained styled page.

## Examples

```bash
# Passive OSINT footprint, JSON only
reconaut scan example.com -p passive -f json

# Full active engagement on an authorized scope, all formats
reconaut scan example.com --active -p full --yes -o ./engagement

# Opt-in nuclei templates (requires nuclei installed + --active)
reconaut scan https://app.example.com --active -p full-vuln --yes

# Verbose run without the banner
reconaut -vv --no-banner scan 192.0.2.10 --active

# Everything bundled, via Docker
docker run --rm -v "$PWD/output:/app/output" reconaut scan example.com --active --yes -p full
```
