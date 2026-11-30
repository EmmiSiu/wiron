"""Tests de los validadores de entrada."""

from __future__ import annotations

import pytest

from wiron.core.validators import validate_bssid, validate_channel, validate_interface


@pytest.mark.parametrize("name", ["wlan0", "wlan0mon", "wlp2s0", "mon.1"])
def test_valid_interfaces(name):
    assert validate_interface(name) == name


@pytest.mark.parametrize("name", ["wlan0; rm -rf /", "a b", "", "x" * 40, "$(reboot)"])
def test_invalid_interfaces(name):
    with pytest.raises(ValueError):
        validate_interface(name)


def test_validate_bssid_normalizes():
    assert validate_bssid("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"


@pytest.mark.parametrize("bad", ["AA:BB:CC:DD:EE", "ZZ:BB:CC:DD:EE:FF", "notamac", ""])
def test_invalid_bssid(bad):
    with pytest.raises(ValueError):
        validate_bssid(bad)


@pytest.mark.parametrize("ch", [1, 6, 11, 36, 165, 196])
def test_valid_channels(ch):
    assert validate_channel(ch) == ch


@pytest.mark.parametrize("ch", [0, -1, 300, 1000])
def test_invalid_channels(ch):
    with pytest.raises(ValueError):
        validate_channel(ch)
