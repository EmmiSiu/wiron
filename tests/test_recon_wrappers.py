"""Tests de los wrappers de reconocimiento (bettercap, kismet)."""

from __future__ import annotations

import pytest

from wiron.core.testing import FakeRunner
from wiron.modules.bettercap import Bettercap
from wiron.modules.kismet import Kismet


def test_bettercap_build_argv():
    argv = Bettercap.build_argv("wlan0mon", caplet="wifi.recon")
    assert argv[:3] == ["bettercap", "-iface", "wlan0mon"]
    assert "-caplet" in argv and "wifi.recon" in argv


def test_bettercap_rejects_bad_interface():
    with pytest.raises(ValueError):
        Bettercap.build_argv("wlan0 && reboot")


def test_bettercap_build_argv_eval():
    argv = Bettercap.build_argv("wlan0mon", eval_cmds="wifi.recon on; wifi.show")
    assert argv[:3] == ["bettercap", "-iface", "wlan0mon"]
    assert "-eval" in argv and "wifi.recon on; wifi.show" in argv
    assert "-caplet" not in argv


def test_bettercap_launch_requires_tool():
    cmd = Bettercap(runner=FakeRunner()).build_launch_command("wlan0mon")
    assert cmd == ["bettercap", "-iface", "wlan0mon"]


def test_bettercap_launch_with_eval():
    cmd = Bettercap(runner=FakeRunner()).build_launch_command(
        "wlan0mon", eval_cmds="ble.recon on"
    )
    assert cmd == ["bettercap", "-iface", "wlan0mon", "-eval", "ble.recon on"]


def test_kismet_build_argv():
    assert Kismet.build_argv("wlan1") == ["kismet", "-c", "wlan1"]


def test_kismet_rejects_bad_interface():
    with pytest.raises(ValueError):
        Kismet.build_argv("a b c")
