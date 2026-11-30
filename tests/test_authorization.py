"""Tests de los controles de autorización y alcance."""

from __future__ import annotations

from pathlib import Path

import pytest

from wiron.authorization import (
    EngagementScope,
    ensure_target_authorized,
    is_acknowledged,
    load_scope,
    require_acknowledgement,
)
from wiron.core.exceptions import AuthorizationError


def test_acknowledgement_env(monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    assert is_acknowledged() is True
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "no")
    assert is_acknowledged() is False
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    assert is_acknowledged() is False


def test_require_acknowledgement_raises(monkeypatch):
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    with pytest.raises(AuthorizationError):
        require_acknowledgement()


def test_undefined_scope_allows_everything():
    scope = EngagementScope()
    assert scope.allows(bssid="AA:BB:CC:DD:EE:FF") is True


def test_defined_scope_restricts():
    scope = EngagementScope(
        authorized_bssids=frozenset({"aa:bb:cc:dd:ee:ff"}),
        authorized_ssids=frozenset({"WIRON_LAB"}),
        defined=True,
    )
    assert scope.allows(bssid="AA:BB:CC:DD:EE:FF") is True
    assert scope.allows(ssid="WIRON_LAB") is True
    assert scope.allows(bssid="00:00:00:00:00:00") is False


def test_load_scope_from_yaml(tmp_path: Path):
    f = tmp_path / "scope.yml"
    f.write_text(
        "authorized_bssids:\n  - AA-BB-CC-DD-EE-FF\nauthorized_ssids:\n  - WIRON_LAB\n",
        encoding="utf-8",
    )
    scope = load_scope(f)
    assert scope.defined is True
    # Normaliza separadores de MAC a ':'.
    assert "aa:bb:cc:dd:ee:ff" in scope.authorized_bssids
    assert "WIRON_LAB" in scope.authorized_ssids


def test_load_scope_missing_file(tmp_path: Path):
    scope = load_scope(tmp_path / "nope.yml")
    assert scope.defined is False


def test_ensure_target_authorized_ok(monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    scope = EngagementScope(authorized_bssids=frozenset({"aa:bb:cc:dd:ee:ff"}), defined=True)
    # No debe lanzar.
    ensure_target_authorized(scope, bssid="AA:BB:CC:DD:EE:FF")
