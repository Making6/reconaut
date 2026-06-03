"""A small built-in content-discovery wordlist and a helper to materialise it.

For real engagements pass ``--config`` with a ``wordlist:`` pointing at SecLists or
similar. This embedded list keeps content discovery usable out of the box.
"""

from __future__ import annotations

import tempfile
from functools import lru_cache
from pathlib import Path

COMMON_PATHS: tuple[str, ...] = (
    ".env",
    ".git",
    ".git/config",
    ".well-known",
    ".DS_Store",
    "actuator",
    "admin",
    "administrator",
    "api",
    "api/v1",
    "api/v2",
    "app",
    "assets",
    "backup",
    "backups",
    "cgi-bin",
    "config",
    "console",
    "css",
    "dashboard",
    "data",
    "db",
    "debug",
    "dev",
    "doc",
    "docs",
    "download",
    "files",
    "ftp",
    "graphql",
    "health",
    "healthz",
    "home",
    "images",
    "img",
    "include",
    "includes",
    "index.html",
    "index.php",
    "js",
    "lib",
    "login",
    "logout",
    "logs",
    "mail",
    "media",
    "metrics",
    "old",
    "panel",
    "phpinfo.php",
    "private",
    "prod",
    "public",
    "robots.txt",
    "secret",
    "server-status",
    "setup",
    "sitemap.xml",
    "src",
    "staging",
    "static",
    "stats",
    "status",
    "swagger",
    "swagger-ui",
    "temp",
    "test",
    "tmp",
    "upload",
    "uploads",
    "user",
    "users",
    "vendor",
    "web",
    "webmail",
    "wp-admin",
    "wp-content",
    "wp-login.php",
)


@lru_cache(maxsize=1)
def ensure_default_wordlist() -> Path:
    """Write the embedded wordlist to a temp file (once) and return its path."""
    path = Path(tempfile.gettempdir()) / "reconaut-common.txt"
    if not path.exists():
        path.write_text("\n".join(COMMON_PATHS) + "\n", encoding="utf-8")
    return path
