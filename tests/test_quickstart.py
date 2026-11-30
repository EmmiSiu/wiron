"""Tests del flujo guiado quickstart."""

from __future__ import annotations

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.config import Config
from wiron.core.testing import FakeRunner
from wiron.quickstart import run_quickstart
from wiron.services import WironService

AIREPLAY_OK = "Injection is working!\nFound 2 APs\n30/30: 100%\n"
IW_INFO_MONITOR = "Interface x\n\ttype monitor\n"


@pytest.fixture
def config(tmp_path) -> Config:
    cfg = Config(home=tmp_path)
    cfg.ensure_dirs()
    (cfg.wordlists_dir / "rockyou.txt").write_text("1234\npassword\n")
    return cfg


@pytest.fixture
def service(config: Config) -> WironService:
    runner = FakeRunner()
    # Respuestas específicas primero: el patrón ["iw","dev"] es subsecuencia de
    # ["iw","dev","wlanN","info"] y capturaría de más si fuera antes.
    runner.add(["iw", "dev", "wlan0", "info"], IW_INFO_MONITOR)
    runner.add(["iw", "dev", "wlan1", "info"], IW_INFO_MONITOR)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["aireplay-ng", "--test"], AIREPLAY_OK)
    return WironService(runner=runner, config=config)


def test_quickstart_full_flow_when_authorized(service, monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    outcome = run_quickstart(service, wordlist="rockyou.txt", duration_s=1)
    names = [s[0] for s in outcome.steps]
    assert names == ["doctor", "interfaz", "monitor", "inyeccion", "pmkid", "reporte"]
    assert outcome.aborted is False
    assert outcome.monitor_interface in {"wlan0", "wlan1"}
    assert outcome.injection_working is True
    assert outcome.report_paths  # se escribió el reporte


def test_quickstart_stops_without_authorization(service, monkeypatch):
    monkeypatch.delenv("WIRON_I_HAVE_AUTHORIZATION", raising=False)
    outcome = run_quickstart(service, duration_s=1)
    last = outcome.steps[-1]
    assert last[0] == "ataque" and last[1] == "skip"
    assert outcome.aborted is False


def test_quickstart_no_attack_flag(service, monkeypatch):
    monkeypatch.setenv("WIRON_I_HAVE_AUTHORIZATION", "yes")
    outcome = run_quickstart(service, do_attack=False, duration_s=1)
    names = [s[0] for s in outcome.steps]
    assert "pmkid" not in names
    assert outcome.steps[-1] == ("ataque", "skip", "Omitido (--no-attack).")
