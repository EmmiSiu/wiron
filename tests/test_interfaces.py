"""Tests de detección y enriquecimiento de interfaces."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import IW_DEV
from wiron.core.interfaces import (
    InterfaceDetector,
    is_injection_friendly_driver,
    parse_iw_dev,
)
from wiron.core.models import Band, InterfaceMode
from wiron.core.sysfs import SysfsReader
from wiron.core.testing import FakeRunner


def test_parse_iw_dev_basic():
    ifaces = parse_iw_dev(IW_DEV)
    names = {i.name for i in ifaces}
    assert names == {"wlan0", "wlan1"}
    by_name = {i.name: i for i in ifaces}
    assert by_name["wlan0"].phy == "phy0"
    assert by_name["wlan0"].mac == "12:34:56:78:9a:bc"
    assert by_name["wlan0"].mode is InterfaceMode.MANAGED
    assert by_name["wlan1"].phy == "phy1"


def test_detector_enriches_capabilities(iw_runner: FakeRunner, fake_sysfs: Path):
    detector = InterfaceDetector(runner=iw_runner, sysfs=SysfsReader(root=fake_sysfs))
    ifaces = detector.detect()
    by_name = {i.name: i for i in ifaces}

    w0 = by_name["wlan0"]
    assert w0.supports_monitor is True
    assert Band.BAND_24 in w0.bands
    assert w0.driver == "ath9k_htc"
    assert w0.chipset and "AR9271" in w0.chipset
    assert w0.is_usb is True
    assert w0.is_up is True
    # Driver de buena reputación => pista de inyección, pero sin test confirmado.
    assert w0.injection_likely is True
    assert w0.supports_injection is None
    assert w0.injection_label == "probable"

    w1 = by_name["wlan1"]
    assert w1.supports_5ghz is True
    assert w1.is_usb is False
    # Sin driver resoluble => sin pista de inyección.
    assert w1.injection_likely is False
    assert w1.injection_label == "?"


def test_injection_friendly_driver():
    assert is_injection_friendly_driver("ath9k_htc") is True
    assert is_injection_friendly_driver("rtl8812au") is True
    assert is_injection_friendly_driver("some_random_driver") is False
    assert is_injection_friendly_driver(None) is False
