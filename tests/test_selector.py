"""Tests de puntuación y selección de interfaces."""

from __future__ import annotations

from wiron.core.models import Band, WifiInterface
from wiron.core.selector import rank_interfaces, score_interface, select_best


def _iface(name, **kw) -> WifiInterface:
    return WifiInterface(name=name, **kw)


def test_monitor_capable_scores_higher_than_not():
    good = _iface("wlan0", supports_monitor=True)
    bad = _iface("wlan1", supports_monitor=False)
    assert score_interface(good).score > score_interface(bad).score


def test_usb_injection_5ghz_bonuses_accumulate():
    base = _iface("wlan0", supports_monitor=True)
    loaded = _iface(
        "wlan1",
        supports_monitor=True,
        is_usb=True,
        driver="rtl8812au",
        bands=(Band.BAND_5,),
        channels=(36, 40, 44, 48),
    )
    assert score_interface(loaded).score > score_interface(base).score


def test_select_best_prefers_monitor_capable():
    ifaces = [
        _iface("wlan0", supports_monitor=False),
        _iface("wlan1", supports_monitor=True, driver="ath9k_htc", is_usb=True),
    ]
    best = select_best(ifaces)
    assert best is not None and best.name == "wlan1"


def test_select_best_returns_none_without_monitor():
    ifaces = [_iface("wlan0", supports_monitor=False)]
    assert select_best(ifaces) is None


def test_ranking_is_sorted_descending():
    ifaces = [
        _iface("a", supports_monitor=True),
        _iface("b", supports_monitor=True, is_usb=True, driver="mt7612u", bands=(Band.BAND_5,)),
        _iface("c", supports_monitor=False),
    ]
    ranked = rank_interfaces(ifaces)
    scores = [r.score for r in ranked]
    assert scores == sorted(scores, reverse=True)
    assert ranked[0].interface.name == "b"
