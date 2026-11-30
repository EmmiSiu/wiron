"""Tests de la capa CLI (parser y renderizado, sin hardware)."""

from __future__ import annotations

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.cli import _build_parser, _print_caplets, _print_interfaces, _print_tools
from wiron.core.testing import FakeRunner
from wiron.services import WironService


@pytest.fixture
def service() -> WironService:
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    return WironService(runner=runner)


def test_parser_interfaces():
    args = _build_parser().parse_args(["interfaces"])
    assert args.command == "interfaces"


def test_parser_monitor():
    args = _build_parser().parse_args(["monitor", "start", "wlan0", "--kill"])
    assert args.command == "monitor"
    assert args.action == "start"
    assert args.interface == "wlan0"
    assert args.kill is True


def test_parser_report_summary():
    args = _build_parser().parse_args(["report-summary", "--no-write"])
    assert args.command == "report-summary"
    assert args.no_write is True


def test_parser_scan_defaults():
    args = _build_parser().parse_args(["scan", "wlan0mon"])
    assert args.duration == 20.0
    assert args.channel is None


def test_parser_wps():
    args = _build_parser().parse_args(
        ["wps", "wlan0mon", "AA:BB:CC:DD:EE:FF", "--channel", "6", "--no-pixie"]
    )
    assert args.command == "wps"
    assert args.bssid == "AA:BB:CC:DD:EE:FF"
    assert args.channel == 6
    assert args.no_pixie is True


def test_parser_wps_scan():
    args = _build_parser().parse_args(["wps-scan", "wlan0mon", "--channel", "6"])
    assert args.command == "wps-scan"
    assert args.channel == 6


def test_run_wps_scan_renders(capsys):
    from wiron.cli import _run_wps_scan

    runner = FakeRunner()
    runner.add(["wash", "-i", "wlan0mon"], "AA:BB:CC:DD:EE:FF  6  -50  2.0  No  WIRON_LAB\n")
    svc = WironService(runner=runner)
    args = _build_parser().parse_args(["wps-scan", "wlan0mon"])
    rc = _run_wps_scan(svc, args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "WIRON_LAB" in out and "aa:bb:cc:dd:ee:ff" in out


def test_version_exits():
    with pytest.raises(SystemExit) as exc:
        _build_parser().parse_args(["--version"])
    assert exc.value.code == 0


def test_parser_doctor():
    args = _build_parser().parse_args(["doctor"])
    assert args.command == "doctor"


def test_parser_dry_run_global():
    args = _build_parser().parse_args(["--dry-run", "monitor", "start", "wlan0"])
    assert args.dry_run is True
    assert args.command == "monitor"


def test_print_doctor_renders(service: WironService, capsys):
    from wiron.cli import _print_doctor

    rc = _print_doctor(service)
    assert rc in (0, 1)
    out = capsys.readouterr().out
    assert "doctor" in out.lower() or "Chequeo" in out


def test_print_interfaces_renders(service: WironService, capsys):
    rc = _print_interfaces(service)
    assert rc == 0
    out = capsys.readouterr().out
    assert "wlan0" in out and "wlan1" in out


def test_print_tools_renders(service: WironService, capsys):
    rc = _print_tools(service)
    assert rc == 0
    out = capsys.readouterr().out
    assert "aircrack-ng" in out


def test_parser_caplets():
    args = _build_parser().parse_args(["caplets"])
    assert args.command == "caplets"


def test_parser_bettercap_caplet():
    args = _build_parser().parse_args(["bettercap", "wlan0mon", "--caplet", "wifi-recon"])
    assert args.command == "bettercap"
    assert args.caplet == "wifi-recon"


def test_print_caplets_renders(service: WironService, capsys):
    rc = _print_caplets(service)
    assert rc == 0
    out = capsys.readouterr().out
    assert "wifi-recon" in out and "bettercap -eval" in out


def test_run_wps_writes_report(tmp_path, monkeypatch):
    import json

    from wiron.cli import _run_wps
    from wiron.config import Config

    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    runner.add(
        ["reaver", "-b", "aa:bb:cc:dd:ee:ff"],
        "[+] WPS PIN: '12345670'\n[+] WPA PSK: 'laclave'\n[+] AP SSID: 'LAB'\n",
    )
    svc = WironService(runner=runner, config=Config(home=tmp_path))
    args = _build_parser().parse_args(["wps", "wlan0mon", "AA:BB:CC:DD:EE:FF", "--report"])

    rc = _run_wps(svc, args)
    assert rc == 0
    reports = list((tmp_path / "reports").glob("reporte_*.json"))
    assert reports
    data = json.loads(reports[0].read_text(encoding="utf-8"))
    assert data["wps"][0]["pin"] == "12345670"
    # La PSK recuperada por WPS aparece como credencial del engagement.
    assert data["credentials"][0]["password"] == "laclave"
