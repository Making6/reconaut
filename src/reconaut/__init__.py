"""reconaut — a modular reconnaissance orchestration framework.

reconaut chains the best-known reconnaissance tools and techniques into a single,
repeatable pipeline: passive OSINT, DNS enumeration, live-host discovery, port and
service scanning, TLS analysis, web fingerprinting, content discovery, screenshots
and (optionally) templated vulnerability checks — then renders the findings as
JSON, Markdown and HTML reports.

The framework is built in layers:

* ``native``   — pure-Python implementations that need no external binary, so the
  tool always does something useful out of the box.
* ``adapters`` — thin, uniform wrappers around external tools (nmap, subfinder,
  sslscan, ffuf, ...) that detect availability and parse output into typed models.
* ``modules``  — recon steps that consume and produce data across pipeline phases.
* ``reporting``— renderers that turn the aggregated results into reports.

For authorized security testing and educational use only.
"""

from __future__ import annotations

__version__ = "0.1.0"
__author__ = "Thomas NOYON"
__license__ = "MIT"

__all__ = ["__author__", "__license__", "__version__"]
