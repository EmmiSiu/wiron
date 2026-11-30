"""Tests del parseo de capacidades de iw phy."""

from __future__ import annotations

from tests.conftest import IW_PHY0, IW_PHY1
from wiron.core.capabilities import parse_phy_info
from wiron.core.models import Band


def test_phy0_supports_monitor_and_24ghz():
    caps = parse_phy_info(IW_PHY0)
    assert caps.supports_monitor is True
    assert Band.BAND_24 in caps.bands
    assert Band.BAND_5 not in caps.bands
    # El canal 13 está deshabilitado: no debe contarse.
    assert 13 not in caps.channels
    assert 1 in caps.channels and 6 in caps.channels and 11 in caps.channels
    assert caps.max_txpower_dbm == 20.0


def test_phy1_supports_5ghz():
    caps = parse_phy_info(IW_PHY1)
    assert caps.supports_monitor is True
    assert caps.bands == (Band.BAND_5,)
    assert set(caps.channels) == {36, 40, 48}
    assert caps.max_txpower_dbm == 23.0


def test_empty_input():
    caps = parse_phy_info("")
    assert caps.supports_monitor is False
    assert caps.channels == ()
    assert caps.bands == ()


def test_modes_block_terminates_on_next_section():
    text = (
        "\tSupported interface modes:\n"
        "\t\t * managed\n"
        "\t\t * monitor\n"
        "\tSoftware interface modes (can always be added):\n"
        "\t\t * AP/VLAN\n"
    )
    caps = parse_phy_info(text)
    assert "monitor" in caps.supported_modes
    # 'AP/VLAN' pertenece a otra sección y no debe colarse.
    assert "ap/vlan" not in caps.supported_modes
