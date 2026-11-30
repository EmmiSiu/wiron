"""Tests de la pantalla de ataque de la TUI y su lógica de alcance."""

from __future__ import annotations

import asyncio

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.authorization import EngagementScope
from wiron.core.models import Network
from wiron.core.testing import FakeRunner
from wiron.modules.hashcat import CrackResult
from wiron.services import WironService

pytest.importorskip("textual")

from wiron.tui.app import WironApp  # noqa: E402
from wiron.tui.attack import AttackScreen, tag_networks_scope  # noqa: E402


def _service() -> WironService:
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    return WironService(runner=runner)


def test_tag_networks_scope():
    scope = EngagementScope(authorized_bssids=frozenset({"aa:bb:cc:dd:ee:ff"}), defined=True)
    nets = [
        Network(bssid="aa:bb:cc:dd:ee:ff", ssid="DENTRO"),
        Network(bssid="00:11:22:33:44:55", ssid="FUERA"),
    ]
    tagged = tag_networks_scope(scope, nets)
    assert tagged[0] == (nets[0], True)
    assert tagged[1] == (nets[1], False)


def test_tag_networks_scope_undefined_allows_all():
    tagged = tag_networks_scope(EngagementScope(), [Network(bssid="00:11:22:33:44:55")])
    assert tagged[0][1] is True


def test_attack_screen_composes():
    from textual.widgets import DataTable

    async def scenario() -> None:
        app = WironApp(service=_service())
        async with app.run_test() as pilot:
            await pilot.pause()
            app.push_screen(AttackScreen(app.service, "wlan0mon", EngagementScope()))
            await pilot.pause()
            table = app.screen.query_one("#atk_table", DataTable)
            assert len(table.columns) == 6

    asyncio.run(scenario())


def test_session_state_records():
    app = WironApp(service=_service())
    app.record_capture("captures/x.pcapng")
    app.record_credential(CrackResult(password="k", bssid="aa:bb:cc:dd:ee:ff", ssid="X"))
    assert app.session_captures == ["captures/x.pcapng"]
    assert app.session_credentials[0].password == "k"


def test_main_app_has_attack_bindings():
    keys = {b[0] for b in WironApp.BINDINGS}
    assert {"i", "a", "R"} <= keys
