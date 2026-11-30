"""Tests de la capa CLI (parser y renderizado, sin hardware)."""

from __future__ import annotations

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.cli import _build_parser, _print_interfaces, _print_tools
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


def test_parser_scan_defaults():
    args = _build_parser().parse_args(["scan", "wlan0mon"])
    assert args.duration == 20.0
    assert args.channel is None


def test_version_exits():
    with pytest.raises(SystemExit) as exc:
        _build_parser().parse_args(["--version"])
    assert exc.value.code == 0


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
