"""Tests del wrapper de hcxdumptool."""

from __future__ import annotations

import pytest

from wiron.core.exceptions import AuthorizationError
from wiron.core.testing import FakeRunner
from wiron.modules.hcxdumptool import (
    HcxDumptool,
    flag_for_version,
    parse_version,
)


def test_parse_version():
    assert parse_version("hcxdumptool 6.3.1 (C) 2023") == (6, 3)
    assert parse_version("hcxdumptool 6.2.7") == (6, 2)
    assert parse_version("sin version") is None


def test_flag_for_version():
    assert flag_for_version((6, 3)) == "-w"
    assert flag_for_version((6, 2)) == "-o"
    assert flag_for_version(None) == "-w"  # fallback por defecto


def test_resolve_output_flag_from_version():
    runner = FakeRunner().add(["hcxdumptool", "--version"], "hcxdumptool 6.2.7")
    assert HcxDumptool(runner=runner).resolve_output_flag() == "-o"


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
