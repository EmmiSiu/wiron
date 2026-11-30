"""Tests del wrapper de wash (descubrimiento WPS)."""

from __future__ import annotations

import pytest

from wiron.core.testing import FakeRunner
from wiron.modules.wash import Wash, parse_wash_output

WASH_OUTPUT = """\
BSSID               Ch  dBm  WPS  Lck  ESSID
--------------------------------------------------
AA:BB:CC:DD:EE:FF    6  -50  2.0  No   WIRON_LAB
11:22:33:44:55:66    1  -70  1.0  Yes  VecinoWPS
AA:BB:CC:DD:EE:FF    6  -51  2.0  No   WIRON_LAB
"""


def test_parse_basic_and_dedup():
    nets = parse_wash_output(WASH_OUTPUT)
    assert len(nets) == 2  # el BSSID repetido se deduplica
    by_bssid = {n.bssid: n for n in nets}

    a = by_bssid["aa:bb:cc:dd:ee:ff"]
    assert a.channel == 6
    assert a.rssi == -50
    assert a.wps_version == "2.0"
    assert a.locked is False
    assert a.ssid == "WIRON_LAB"

    b = by_bssid["11:22:33:44:55:66"]
    assert b.locked is True
    assert b.ssid == "VecinoWPS"


def test_parse_skips_header_and_junk():
    nets = parse_wash_output("basura\notra línea sin mac\n")
    assert nets == []


def test_parse_hidden_ssid():
    nets = parse_wash_output("AA:BB:CC:DD:EE:FF  6  -40  2.0  No\n")
    assert len(nets) == 1
    assert nets[0].ssid == ""


def test_build_argv():
    argv = Wash.build_argv("wlan0mon", channel=6)
    assert argv[:3] == ["wash", "-i", "wlan0mon"]
    assert "-c" in argv and "6" in argv


def test_build_argv_rejects_bad_interface():
    with pytest.raises(ValueError):
        Wash.build_argv("wlan0 && reboot")


def test_scan_runs_and_parses():
    runner = FakeRunner()
    runner.add(["wash", "-i", "wlan0mon"], WASH_OUTPUT)
    nets = Wash(runner=runner).scan("wlan0mon", duration_s=5.0)
    assert len(nets) == 2
    assert runner.calls[-1][0] == "wash"
