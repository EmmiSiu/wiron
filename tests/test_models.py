"""Tests de los modelos puros (propiedades derivadas)."""

from __future__ import annotations

import pytest

from wiron.core.models import WifiInterface


@pytest.mark.parametrize(
    ("supports_injection", "injection_likely", "expected"),
    [
        (True, False, "sí"),  # test confirmado: funciona (gana al driver)
        (True, True, "sí"),
        (False, True, "no"),  # test confirmado: no funciona (gana a la pista)
        (False, False, "no"),
        (None, True, "probable"),  # sin test, driver de buena reputación
        (None, False, "?"),  # sin test, sin pistas
    ],
)
def test_injection_label(supports_injection, injection_likely, expected):
    iface = WifiInterface(
        name="wlan0",
        supports_injection=supports_injection,
        injection_likely=injection_likely,
    )
    assert iface.injection_label == expected
