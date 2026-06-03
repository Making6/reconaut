"""Module registry and discovery.

Modules register themselves with the :func:`register` decorator at import time.
:func:`load_builtin_modules` imports every submodule under ``reconaut.modules`` so
that decorators run, then :func:`iter_modules` yields fresh instances.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import TYPE_CHECKING

from reconaut.utils.logging import get_logger

if TYPE_CHECKING:  # avoid a circular import at runtime (modules.base imports us)
    from reconaut.modules.base import Module

_log = get_logger("registry")
_REGISTRY: list[type[Module]] = []


def register(cls: type[Module]) -> type[Module]:
    """Class decorator that adds a :class:`~reconaut.modules.base.Module` to the registry."""
    _REGISTRY.append(cls)
    return cls


def iter_module_classes() -> list[type[Module]]:
    return list(_REGISTRY)


def iter_modules() -> list[Module]:
    """Instantiate every registered module."""
    return [cls() for cls in _REGISTRY]


def load_builtin_modules() -> None:
    """Import all submodules of ``reconaut.modules`` so they self-register."""
    import reconaut.modules as pkg

    for info in pkgutil.walk_packages(pkg.__path__, prefix=f"{pkg.__name__}."):
        if info.name.endswith(".base"):
            continue
        try:
            importlib.import_module(info.name)
        except Exception as exc:
            _log.debug("Could not import module %s: %s", info.name, exc)
