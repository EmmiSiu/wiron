"""Tests del wrapper de la suite aircrack-ng."""

from __future__ import annotations

import pytest

from wiron.authorization import EngagementScope
from wiron.core.exceptions import AuthorizationError
from wiron.core.testing import FakeRunner
from wiron.modules.aircrack import (
    AircrackSuite,
    parse_aircrack_output,
    parse_airodump_csv,
)

AIRODUMP_CSV = """\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2024-01-01 10:00:00, 2024-01-01 10:05:00, 6, 130, WPA2, CCMP, PSK, -42, 120, 0, 0.0.0.0, 9, WIRON_LAB,
11:22:33:44:55:66, 2024-01-01 10:00:00, 2024-01-01 10:05:00, 36, 866, WPA2, CCMP, PSK, -70, 50, 0, 0.0.0.0, 4, Casa,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, 2024-01-01 10:01:00, 2024-01-01 10:05:00, -50, 30, AA:BB:CC:DD:EE:FF,
"""


def test_parse_airodump_csv_parses_aps_and_clients():
    nets = parse_airodump_csv(AIRODUMP_CSV)
    by_bssid = {n.bssid: n for n in nets}
    assert set(by_bssid) == {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
    lab = by_bssid["aa:bb:cc:dd:ee:ff"]
    assert lab.ssid == "WIRON_LAB"
    assert lab.channel == 6
    assert lab.encryption == "WPA2"
    assert lab.signal_dbm == -42
    assert lab.clients == ["99:88:77:66:55:44"]


def test_parse_airodump_csv_handles_empty():
    assert parse_airodump_csv("") == []


def test_parse_aircrack_key_found():
    out = "Some noise\n\tKEY FOUND! [ hunter2 ]\nmore"
    assert parse_aircrack_output(out) == "hunter2"
    assert parse_aircrack_output("no key here") is None


def test_build_scan_argv_includes_channel_and_bssid():
    argv = AircrackSuite.build_scan_argv(
        "wlan0mon", "captures/scan", channel=6, bssid="AA:BB:CC:DD:EE:FF"
    )
    assert argv[0] == "airodump-ng"
    assert "wlan0mon" in argv
    assert "--channel" in argv and "6" in argv
    assert "aa:bb:cc:dd:ee:ff" in argv  # BSSID normalizada


def test_build_scan_argv_rejects_bad_interface():
    with pytest.raises(ValueError):
        AircrackSuite.build_scan_argv("wlan0; rm -rf /", "captures/scan")


def test_build_deauth_argv_shape():
    argv = AircrackSuite.build_deauth_argv("wlan0mon", "AA:BB:CC:DD:EE:FF", count=3)
    assert argv[:3] == ["aireplay-ng", "--deauth", "3"]
    assert argv[-1] == "wlan0mon"


def test_deauth_blocked_without_authorization(monkeypatch):
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    suite = AircrackSuite(runner=FakeRunner())
    with pytest.raises(AuthorizationError):
        suite.deauth("wlan0mon", "AA:BB:CC:DD:EE:FF", scope=EngagementScope())


def test_deauth_blocked_outside_scope(monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    scope = EngagementScope(authorized_bssids=frozenset({"00:00:00:00:00:00"}), defined=True)
    suite = AircrackSuite(runner=FakeRunner())
    with pytest.raises(AuthorizationError):
        suite.deauth("wlan0mon", "AA:BB:CC:DD:EE:FF", scope=scope)
