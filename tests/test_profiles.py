"""Tests de los perfiles de ataque."""

from __future__ import annotations

import pytest

from wiron.profiles import BUILTIN_PROFILES, get_profile, list_profiles


def test_builtin_profiles_present():
    assert {"recon", "pmkid-quick", "pmkid-thorough"} <= set(BUILTIN_PROFILES)


def test_recon_profile_does_not_attack():
    assert BUILTIN_PROFILES["recon"].do_attack is False


def test_get_profile_known():
    p = get_profile("pmkid-quick")
    assert p.duration_s == 30.0 and p.do_attack is True


def test_get_profile_unknown_raises():
    with pytest.raises(KeyError):
        get_profile("no-existe")


def test_list_profiles_merges_yaml(tmp_path):
    (tmp_path / "profiles.yml").write_text(
        "custom:\n  description: mio\n  duration_s: 45\n  wordlist: w.txt\n",
        encoding="utf-8",
    )
    profiles = list_profiles(tmp_path)
    assert "custom" in profiles
    assert profiles["custom"].duration_s == 45.0
    # Los integrados siguen presentes.
    assert "pmkid-quick" in profiles


def test_list_profiles_without_extra_dir():
    assert set(list_profiles()) == set(BUILTIN_PROFILES)
