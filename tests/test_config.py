"""Tests for configuration and profile loading."""

from __future__ import annotations

import pytest

from reconaut.config import DEFAULT_PROFILE, load_config
from reconaut.core.phases import Phase


def test_default_profile_loads() -> None:
    config = load_config(DEFAULT_PROFILE)
    assert config.profile == DEFAULT_PROFILE
    assert config.phase_enabled(Phase.REPORTING)


def test_unknown_profile_raises() -> None:
    with pytest.raises(ValueError, match="Unknown profile"):
        load_config("does-not-exist")


def test_cli_overrides_applied_and_none_ignored() -> None:
    config = load_config("passive", overrides={"active": True, "concurrency": 25, "formats": None})
    assert config.active is True
    assert config.concurrency == 25
    # A None override must not wipe the profile/default value.
    assert config.formats


def test_passive_profile_excludes_active_phases() -> None:
    config = load_config("passive")
    assert config.phase_enabled(Phase.PASSIVE_OSINT)
    assert not config.phase_enabled(Phase.PORT_SCAN)
