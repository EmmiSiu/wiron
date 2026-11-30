"""Tests de la prueba de inyección."""

from __future__ import annotations

import pytest

from wiron.core.injection import InjectionTester, parse_injection_test
from wiron.core.testing import FakeRunner

AIREPLAY_TEST_OK = """\
22:30:00  Trying broadcast probe requests...
22:30:00  Injection is working!
22:30:02  Found 3 APs
22:30:02  00:11:22:33:44:55 - channel: 6 - 'WIRON_LAB'
22:30:03  30/30: 100%
"""

AIREPLAY_TEST_FAIL = """\
22:31:00  Trying broadcast probe requests...
22:31:05  No Answer...
22:31:05  Injection is NOT working, see our forums
"""


def test_parse_injection_working():
    r = parse_injection_test("wlan0mon", AIREPLAY_TEST_OK)
    assert r.working is True
    assert r.responsive_aps == 3
    assert r.best_percentage == 100


def test_parse_injection_failing():
    r = parse_injection_test("wlan0mon", AIREPLAY_TEST_FAIL)
    assert r.working is False


def test_tester_runs_aireplay():
    runner = FakeRunner().add(["aireplay-ng", "--test"], AIREPLAY_TEST_OK)
    result = InjectionTester(runner=runner).test("wlan0mon")
    assert result.working is True
    assert any(c[0] == "aireplay-ng" and "--test" in c for c in runner.calls)


def test_tester_validates_interface():
    with pytest.raises(ValueError):
        InjectionTester(runner=FakeRunner()).test("wlan0 ; reboot")
