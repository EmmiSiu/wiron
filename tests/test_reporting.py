"""Tests de la generación de reportes."""

from __future__ import annotations

import json

from wiron.core.injection import InjectionTestResult
from wiron.core.models import Band, InterfaceMode, Network, WifiInterface
from wiron.modules.hashcat import CrackResult
from wiron.modules.reaver import WpsAttackResult
from wiron.reporting import EngagementReport, write_report


def _sample_report() -> EngagementReport:
    return EngagementReport(
        authorized=True,
        scope_defined=True,
        interfaces=[
            WifiInterface(
                name="wlan0mon",
                driver="ath9k_htc",
                chipset="Atheros AR9271 (ath9k_htc)",
                mode=InterfaceMode.MONITOR,
                supports_monitor=True,
                supports_injection=True,
                bands=(Band.BAND_24,),
                is_usb=True,
            )
        ],
        networks=[
            Network(bssid="aa:bb:cc:dd:ee:ff", ssid="WIRON_LAB", channel=6, encryption="WPA2")
        ],
        credentials=[CrackResult(password="clave", bssid="aa:bb:cc:dd:ee:ff", ssid="WIRON_LAB")],
        injection=InjectionTestResult("wlan0mon", working=True, responsive_aps=3, best_percentage=100),
        captures=["captures/capture_1.pcapng"],
        notes="Engagement de laboratorio.",
    )


def test_to_json_roundtrip():
    report = _sample_report()
    data = json.loads(report.to_json())
    assert data["authorized"] is True
    assert data["interfaces"][0]["name"] == "wlan0mon"
    assert data["networks"][0]["ssid"] == "WIRON_LAB"
    assert data["credentials"][0]["password"] == "clave"
    assert data["injection"]["working"] is True
    assert "disclaimer" in data


def test_to_markdown_contains_sections():
    md = _sample_report().to_markdown()
    assert "# Reporte de auditoría WIRON" in md
    assert "WIRON_LAB" in md
    assert "## Credenciales recuperadas" in md
    assert "## Prueba de inyección" in md


def test_injection_likely_hint_in_report():
    report = EngagementReport(
        interfaces=[
            WifiInterface(
                name="wlan0",
                driver="ath9k_htc",
                chipset="Atheros AR9271 (ath9k_htc)",
                supports_monitor=True,
                supports_injection=None,  # sin test
                injection_likely=True,  # pista por driver
            )
        ],
    )
    data = json.loads(report.to_json())
    assert data["interfaces"][0]["injection_likely"] is True
    assert data["interfaces"][0]["supports_injection"] is None

    md = report.to_markdown()
    assert "| probable |" in md
    assert "estimación por el driver" in md  # nota aclaratoria


def test_wps_section_in_report():
    report = EngagementReport(
        wps=[
            WpsAttackResult(
                bssid="aa:bb:cc:dd:ee:ff",
                success=True,
                pin="12345670",
                psk="laclave",
                ssid="WIRON_LAB",
            )
        ],
    )
    md = report.to_markdown()
    assert "## WPS" in md
    assert "12345670" in md and "laclave" in md

    data = json.loads(report.to_json())
    assert data["wps"][0]["success"] is True
    assert data["wps"][0]["pin"] == "12345670"
    assert data["wps"][0]["psk"] == "laclave"


def test_no_wps_section_when_empty():
    md = EngagementReport().to_markdown()
    assert "## WPS" not in md


def test_write_report_creates_files(tmp_path):
    paths = write_report(_sample_report(), tmp_path)
    suffixes = {p.suffix for p in paths}
    assert suffixes == {".md", ".json"}
    for p in paths:
        assert p.is_file() and p.stat().st_size > 0


def test_write_report_single_format(tmp_path):
    paths = write_report(_sample_report(), tmp_path, formats=("json",))
    assert len(paths) == 1 and paths[0].suffix == ".json"
