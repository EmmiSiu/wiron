"""Tests de la fachada de servicios (caché de inyección)."""

from __future__ import annotations

import json

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.config import Config
from wiron.core.testing import FakeRunner
from wiron.services import WironService

AIREPLAY_OK = "Injection is working!\nFound 2 APs\n30/30: 100%\n"


def _service() -> WironService:
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    runner.add(["aireplay-ng", "--test"], AIREPLAY_OK)
    return WironService(runner=runner)


def test_engagement_summary_end_to_end(tmp_path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "reporte_1.json").write_text(
        json.dumps(
            {
                "generated_at": "2026-01-01T10:00:00Z",
                "authorized": True,
                "networks": [{"bssid": "AA", "ssid": "LAB"}],
                "credentials": [{"bssid": "AA", "ssid": "LAB", "password": "clave"}],
                "captures": ["c/1.pcapng"],
            }
        ),
        encoding="utf-8",
    )
    svc = WironService(runner=FakeRunner(), config=Config(home=tmp_path))

    summary, paths = svc.write_engagement_summary()
    assert summary.runs == 1
    assert len(summary.credentials) == 1
    assert any(p.name.startswith("resumen_engagement") for p in paths)
    assert all(p.is_file() for p in paths)


def test_injection_result_is_cached_on_interface():
    svc = _service()
    # Antes de probar: capacidad de inyección desconocida.
    before = {i.name: i for i in svc.list_interfaces()}
    assert before["wlan0"].supports_injection is None

    result = svc.test_injection("wlan0")
    assert result.working is True

    # Después: list_interfaces refleja la inyección confirmada.
    after = {i.name: i for i in svc.list_interfaces()}
    assert after["wlan0"].supports_injection is True
    # Las demás interfaces siguen sin confirmar.
    assert after["wlan1"].supports_injection is None


def test_bettercap_named_caplet_resolves_to_eval():
    svc = _service()
    argv = svc.bettercap_command("wlan0mon", caplet="wifi-recon")
    assert "-eval" in argv
    assert "wifi.recon on" in " ".join(argv)
    assert "-caplet" not in argv


def test_bettercap_path_caplet_passed_through():
    svc = _service()
    argv = svc.bettercap_command("wlan0mon", caplet="/opt/mi.cap")
    assert "-caplet" in argv and "/opt/mi.cap" in argv
    assert "-eval" not in argv


def test_caplets_lists_builtins():
    svc = _service()
    names = set(svc.caplets())
    assert {"wifi-recon", "net-recon", "ble-recon"} <= names


def test_wps_attack_authorized(monkeypatch, tmp_path):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    runner = FakeRunner()
    runner.add(
        ["reaver", "-b", "aa:bb:cc:dd:ee:ff"],
        "[+] WPS PIN: '12345670'\n[+] WPA PSK: 'laclave'\n",
    )
    svc = WironService(runner=runner, config=Config(home=tmp_path))  # scope sin definir
    res = svc.wps_attack("wlan0mon", "AA:BB:CC:DD:EE:FF")
    assert res.success is True
    assert res.pin == "12345670"
    assert res.psk == "laclave"


def test_wps_scan_lists_aps():
    runner = FakeRunner()
    runner.add(
        ["wash", "-i", "wlan0mon"],
        "AA:BB:CC:DD:EE:FF  6  -50  2.0  No  WIRON_LAB\n",
    )
    svc = WironService(runner=runner)
    nets = svc.wps_scan("wlan0mon", duration_s=5.0)
    assert len(nets) == 1
    assert nets[0].bssid == "aa:bb:cc:dd:ee:ff"
    assert nets[0].ssid == "WIRON_LAB"
