"""Tests de los chequeos de preflight (doctor)."""

from __future__ import annotations

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.config import Config
from wiron.core.preflight import Doctor, Severity, parse_rfkill, summarize
from wiron.core.testing import FakeRunner

RFKILL_OK = """\
0: phy0: Wireless LAN
\tSoft blocked: no
\tHard blocked: no
1: hci0: Bluetooth
\tSoft blocked: yes
\tHard blocked: no
"""

RFKILL_BLOCKED = """\
0: phy0: Wireless LAN
\tSoft blocked: yes
\tHard blocked: no
"""


@pytest.fixture
def config(tmp_path) -> Config:
    cfg = Config(home=tmp_path)
    cfg.ensure_dirs()
    (cfg.wordlists_dir / "rockyou.txt").write_text("1234\n")
    return cfg


def _runner() -> FakeRunner:
    r = FakeRunner()
    r.add(["iw", "dev"], IW_DEV)
    r.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    r.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    r.add(["rfkill", "list"], RFKILL_OK)
    r.add(["hcxdumptool", "--version"], "hcxdumptool 6.3.1 (C) ...")
    return r


def test_parse_rfkill():
    devs = parse_rfkill(RFKILL_OK)
    assert len(devs) == 2
    wlan = next(d for d in devs if "Wireless" in d.type)
    assert wlan.soft_blocked is False
    bt = next(d for d in devs if "Bluetooth" in d.type)
    assert bt.soft_blocked is True


def test_doctor_all_green(config):
    results = Doctor(runner=_runner(), config=config).run_all()
    assert len(results) == 9
    assert summarize(results) is not Severity.ERROR
    by_name = {r.name: r for r in results}
    assert "monitor" in by_name["Interfaces WiFi"].detail
    assert "-w" in by_name["hcxdumptool"].detail
    assert by_name["Wordlists"].severity is Severity.OK


def test_doctor_reports_missing_iw(config):
    runner = _runner()
    runner.available = {"ip", "rfkill", "pgrep", "hcxdumptool"}  # iw ausente
    results = Doctor(runner=runner, config=config).run_all()
    by_name = {r.name: r for r in results}
    assert by_name["Binario iw"].severity is Severity.ERROR
    assert summarize(results) is Severity.ERROR


def test_doctor_warns_rfkill_blocked(config):
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["rfkill", "list"], RFKILL_BLOCKED)
    results = Doctor(runner=runner, config=config).run_all()
    rfkill = next(r for r in results if r.name == "rfkill")
    assert rfkill.severity is Severity.WARN


def test_doctor_warns_without_wordlists(tmp_path):
    cfg = Config(home=tmp_path)
    cfg.ensure_dirs()
    results = Doctor(runner=_runner(), config=cfg).run_all()
    wl = next(r for r in results if r.name == "Wordlists")
    assert wl.severity is Severity.WARN
