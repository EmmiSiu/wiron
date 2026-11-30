"""Tests del wrapper de reaver (ataques WPS)."""

from __future__ import annotations

import pytest

from wiron.authorization import EngagementScope
from wiron.core.exceptions import AuthorizationError
from wiron.core.testing import FakeRunner
from wiron.modules.reaver import Reaver, parse_reaver_output

REAVER_OK = """
[+] Pixie-Dust
[+] Running pixiewps...
[+] WPS PIN: '12345670'
[+] WPA PSK: 'laclaveultrasecreta'
[+] AP SSID: 'WIRON_LAB'
"""

REAVER_FAIL = """
[+] Trying pin "12345670"
[!] WPS transaction failed, re-trying last pin
[-] No encontrado.
"""


def test_build_argv_pixie_default():
    argv = Reaver.build_argv("wlan0mon", "AA:BB:CC:DD:EE:FF")
    assert argv[:5] == ["reaver", "-i", "wlan0mon", "-b", "aa:bb:cc:dd:ee:ff"]
    assert "-K" in argv and "1" in argv  # Pixie Dust activado por defecto


def test_build_argv_channel_and_pin_no_pixie():
    argv = Reaver.build_argv(
        "wlan0mon", "AA:BB:CC:DD:EE:FF", channel=6, pixie_dust=False, pin="12345670"
    )
    assert "-c" in argv and "6" in argv
    assert "-K" not in argv
    assert "-p" in argv and "12345670" in argv


def test_build_argv_rejects_bad_bssid():
    with pytest.raises(ValueError):
        Reaver.build_argv("wlan0mon", "no-es-mac")


def test_build_argv_rejects_bad_pin():
    with pytest.raises(ValueError):
        Reaver.build_argv("wlan0mon", "AA:BB:CC:DD:EE:FF", pin="abcd")


def test_parse_success():
    res = parse_reaver_output("aa:bb:cc:dd:ee:ff", REAVER_OK)
    assert res.success is True
    assert res.pin == "12345670"
    assert res.psk == "laclaveultrasecreta"
    assert res.ssid == "WIRON_LAB"


def test_parse_failure():
    res = parse_reaver_output("aa:bb:cc:dd:ee:ff", REAVER_FAIL)
    assert res.success is False
    assert res.pin is None and res.psk is None


def test_attack_blocked_without_authorization(monkeypatch):
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    reaver = Reaver(runner=FakeRunner())
    with pytest.raises(AuthorizationError):
        reaver.attack("wlan0mon", "AA:BB:CC:DD:EE:FF", scope=EngagementScope())


def test_attack_blocked_out_of_scope(monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    scope = EngagementScope(authorized_bssids=frozenset({"aa:bb:cc:dd:ee:ff"}), defined=True)
    reaver = Reaver(runner=FakeRunner())
    with pytest.raises(AuthorizationError):
        reaver.attack("wlan0mon", "00:11:22:33:44:55", scope=scope)


def test_attack_authorized_runs_and_parses(monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    runner = FakeRunner()
    runner.add(["reaver", "-b", "aa:bb:cc:dd:ee:ff"], REAVER_OK)
    reaver = Reaver(runner=runner)
    res = reaver.attack("wlan0mon", "AA:BB:CC:DD:EE:FF", scope=EngagementScope())
    assert res.success is True
    assert res.pin == "12345670"
    # Se ejecutó reaver con Pixie Dust.
    called = runner.calls[-1]
    assert "reaver" in called[0] and "-K" in called
