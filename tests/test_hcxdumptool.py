"""Tests del wrapper de hcxdumptool."""

from __future__ import annotations

import pytest

from wiron.core.exceptions import AuthorizationError
from wiron.core.testing import FakeRunner
from wiron.modules.hcxdumptool import HcxDumptool


def test_build_argv_shape():
    argv = HcxDumptool.build_argv("wlan0mon", "cap.pcapng", channel=6)
    assert argv[0] == "hcxdumptool"
    assert "-i" in argv and "wlan0mon" in argv
    assert "-w" in argv and "cap.pcapng" in argv
    assert "-c" in argv and "6" in argv


def test_build_argv_rejects_bad_interface():
    with pytest.raises(ValueError):
        HcxDumptool.build_argv("wlan0 && reboot", "cap.pcapng")


def test_capture_requires_authorization(monkeypatch, tmp_path):
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    tool = HcxDumptool(runner=FakeRunner())
    with pytest.raises(AuthorizationError):
        tool.capture("wlan0mon", captures_dir=tmp_path)


def test_capture_runs_when_authorized(monkeypatch, tmp_path):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    runner = FakeRunner()
    tool = HcxDumptool(runner=runner)
    # Sin hardware no se crea el pcapng → devuelve None, pero debe haberse
    # invocado hcxdumptool (y no lanzar).
    result = tool.capture("wlan0mon", duration_s=0.1, captures_dir=tmp_path)
    assert result is None
    assert any(call[0] == "hcxdumptool" for call in runner.calls)
