"""Tests del wrapper de hcxpcapngtool (hcxtools)."""

from __future__ import annotations

from wiron.core.testing import FakeRunner
from wiron.modules.hcxtools import HcxTools, parse_conversion_summary


def test_build_argv_shape():
    argv = HcxTools.build_argv("cap.pcapng", "out.22000")
    assert argv == ["hcxpcapngtool", "-o", "out.22000", "cap.pcapng"]


def test_parse_conversion_summary():
    text = (
        "PMKID(s) written to 22000 hash file... : 2\n"
        "EAPOL pairs written to 22000 hash file.: 3\n"
        "unrelated line\n"
    )
    summary = parse_conversion_summary(text)
    assert any("pmkid" in k for k in summary)
    assert any("eapol" in k for k in summary)


def test_convert_returns_path_when_hashes_written(tmp_path):
    pcapng = tmp_path / "cap.pcapng"
    pcapng.write_text("x")
    out = tmp_path / "cap.22000"
    out.write_text("WPA*01*...")  # simula salida con hashes
    runner = FakeRunner().add(["hcxpcapngtool"], "PMKID(s) written ... : 1")
    tool = HcxTools(runner=runner)
    result = tool.convert(pcapng)
    assert result == out


def test_convert_returns_none_without_hashes(tmp_path):
    pcapng = tmp_path / "cap.pcapng"
    pcapng.write_text("x")
    tool = HcxTools(runner=FakeRunner())
    assert tool.convert(pcapng) is None  # no se creó el .22000
