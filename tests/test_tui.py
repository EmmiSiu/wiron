"""Tests de humo de la TUI usando el piloto headless de Textual."""

from __future__ import annotations

import asyncio

import pytest

from tests.conftest import IW_DEV, IW_PHY0, IW_PHY1
from wiron.core.testing import FakeRunner
from wiron.services import WironService

pytest.importorskip("textual")


def _service() -> WironService:
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    return WironService(runner=runner)


def test_app_composes_and_lists_interfaces():
    from textual.widgets import DataTable

    from wiron.tui.app import WironApp

    async def scenario() -> None:
        app = WironApp(service=_service())
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.pause()
            table = app.query_one("#iface_table", DataTable)
            assert len(table.columns) == 7
            assert app.title == "WIRON"

    asyncio.run(scenario())
