"""Tests de gestión de modo monitor."""

from __future__ import annotations

import pytest

from tests.conftest import IW_INFO_MANAGED, IW_INFO_MONITOR
from wiron.core.exceptions import MonitorModeError
from wiron.core.models import InterfaceMode
from wiron.core.monitor import MonitorManager
from wiron.core.shell import SubprocessRunner
from wiron.core.testing import FakeRunner


def test_enable_monitor_via_iw_issues_expected_commands():
    runner = FakeRunner()
    # current_mode se llama antes (managed) y después (monitor).
    # El FakeRunner devuelve según el último patrón que coincida; usamos una
    # secuencia: primero managed, luego monitor. Simulamos con un contador.
    states = [IW_INFO_MANAGED, IW_INFO_MONITOR]

    def run(argv, *, timeout=30.0, check=False, input_text=None):
        runner.calls.append(tuple(argv))
        if argv[:3] == ["iw", "dev", "wlan0"] and argv[-1] == "info":
            return _result(argv, states.pop(0) if states else IW_INFO_MONITOR)
        return _result(argv, "")

    runner.run = run  # type: ignore[assignment]

    mgr = MonitorManager(runner=runner)
    result = mgr.enable_monitor("wlan0", method="iw")

    assert result.success is True
    assert result.new_mode is InterfaceMode.MONITOR
    assert ("ip", "link", "set", "wlan0", "down") in runner.calls
    assert ("iw", "dev", "wlan0", "set", "type", "monitor") in runner.calls
    assert ("ip", "link", "set", "wlan0", "up") in runner.calls


def test_enable_monitor_noop_if_already_monitor():
    runner = FakeRunner().add(["iw", "dev", "wlan0", "info"], IW_INFO_MONITOR)
    mgr = MonitorManager(runner=runner)
    result = mgr.enable_monitor("wlan0")
    assert result.success is True
    assert "ya estaba" in result.message


def test_enable_monitor_raises_if_mode_not_applied():
    # current_mode siempre devuelve managed → el cambio "no se aplicó".
    runner = FakeRunner().add(["iw", "dev", "wlan0", "info"], IW_INFO_MANAGED)
    mgr = MonitorManager(runner=runner)
    with pytest.raises(MonitorModeError):
        mgr.enable_monitor("wlan0", method="iw")


def test_airmon_detects_renamed_interface():
    runner = FakeRunner()
    runner.add(
        ["airmon-ng", "start", "wlan0"],
        "(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)",
    )
    runner.add(["iw", "dev", "wlan0", "info"], IW_INFO_MANAGED)
    runner.add(["iw", "dev", "wlan0mon", "info"], IW_INFO_MONITOR)
    mgr = MonitorManager(runner=runner)
    result = mgr.enable_monitor("wlan0", method="airmon-ng")
    assert result.success is True
    assert result.interface == "wlan0mon"


def test_enable_monitor_dry_run_succeeds_without_hardware():
    mgr = MonitorManager(runner=SubprocessRunner(dry_run=True))
    result = mgr.enable_monitor("wlan0", method="iw")
    assert result.success is True
    assert result.new_mode is InterfaceMode.MONITOR
    assert result.message == "(dry-run)"


def _result(argv, stdout):
    from wiron.core.models import CommandResult

    return CommandResult(tuple(argv), 0, stdout, "", 0.0)
