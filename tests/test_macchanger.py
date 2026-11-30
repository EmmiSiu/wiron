"""Tests del wrapper de macchanger."""

from __future__ import annotations

import pytest

from wiron.core.testing import FakeRunner
from wiron.modules.macchanger import MacChanger, parse_macchanger

MACCHANGER_OUTPUT = """\
Current MAC:   00:11:22:33:44:55 (Vendor)
Permanent MAC: 00:11:22:33:44:55 (Vendor)
New MAC:       aa:bb:cc:dd:ee:ff (unknown)
"""


def test_parse_macchanger():
    macs = parse_macchanger(MACCHANGER_OUTPUT)
    assert macs["current"] == "00:11:22:33:44:55"
    assert macs["permanent"] == "00:11:22:33:44:55"
    assert macs["new"] == "aa:bb:cc:dd:ee:ff"


def test_build_argv_modes():
    assert MacChanger.build_argv("wlan0", mode="random") == ["macchanger", "-r", "wlan0"]
    assert MacChanger.build_argv("wlan0", mode="permanent") == ["macchanger", "-p", "wlan0"]
    assert MacChanger.build_argv("wlan0", mode="show") == ["macchanger", "-s", "wlan0"]
    assert MacChanger.build_argv("wlan0", mode="set", mac="AA:BB:CC:DD:EE:FF") == [
        "macchanger", "-m", "aa:bb:cc:dd:ee:ff", "wlan0"
    ]


def test_build_argv_set_requires_mac():
    with pytest.raises(ValueError):
        MacChanger.build_argv("wlan0", mode="set")


def test_build_argv_rejects_bad_interface():
    with pytest.raises(ValueError):
        MacChanger.build_argv("wlan0; rm -rf /", mode="random")


def test_change_brings_interface_down_and_up():
    runner = FakeRunner().add(["macchanger", "-r"], MACCHANGER_OUTPUT)
    new_mac = MacChanger(runner=runner).change("wlan0")
    assert new_mac == "aa:bb:cc:dd:ee:ff"
    assert ("ip", "link", "set", "wlan0", "down") in runner.calls
    assert ("ip", "link", "set", "wlan0", "up") in runner.calls


def test_show_returns_macs():
    runner = FakeRunner().add(["macchanger", "-s"], MACCHANGER_OUTPUT)
    macs = MacChanger(runner=runner).show("wlan0")
    assert macs["permanent"] == "00:11:22:33:44:55"


def test_dry_run_skips_tool_requirement():
    from wiron.core.shell import SubprocessRunner

    # En dry-run, require() no debe exigir que macchanger esté instalado.
    MacChanger(runner=SubprocessRunner(dry_run=True)).require()
