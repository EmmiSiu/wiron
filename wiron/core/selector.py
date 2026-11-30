"""Selección de la mejor interfaz para auditoría.

Puntúa cada interfaz de forma transparente y determinista para poder justificar
ante el usuario por qué se recomienda una u otra. Los pesos están centralizados
para facilitar su ajuste.
"""

from __future__ import annotations

from dataclasses import dataclass

from wiron.core.interfaces import is_injection_friendly_driver
from wiron.core.models import WifiInterface

# Pesos de puntuación (ajustables en un solo lugar).
W_MONITOR = 100  # requisito casi imprescindible para auditoría
W_INJECTION_DRIVER = 40  # driver con buena reputación de inyección
W_5GHZ = 25  # soporte de 5/6 GHz amplía la cobertura
W_USB = 10  # adaptador externo (suele ser de mayor ganancia)
W_PER_CHANNEL = 1  # ligera preferencia por más canales disponibles
CHANNEL_SCORE_CAP = 20  # tope para que el nº de canales no domine


@dataclass(slots=True, frozen=True)
class ScoredInterface:
    """Interfaz junto a su puntuación y las razones que la justifican."""

    interface: WifiInterface
    score: int
    reasons: tuple[str, ...]


def score_interface(iface: WifiInterface) -> ScoredInterface:
    """Calcula la puntuación de una interfaz y las razones asociadas."""
    score = 0
    reasons: list[str] = []

    if iface.supports_monitor:
        score += W_MONITOR
        reasons.append("soporta modo monitor")
    else:
        reasons.append("NO soporta modo monitor")

    if is_injection_friendly_driver(iface.driver):
        score += W_INJECTION_DRIVER
        reasons.append(f"driver con buena reputación de inyección ({iface.driver})")

    if iface.supports_5ghz:
        score += W_5GHZ
        reasons.append("soporta 5/6 GHz")

    if iface.is_usb:
        score += W_USB
        reasons.append("adaptador USB externo")

    if iface.channels:
        bonus = min(len(iface.channels) * W_PER_CHANNEL, CHANNEL_SCORE_CAP)
        score += bonus
        reasons.append(f"{len(iface.channels)} canales disponibles")

    return ScoredInterface(interface=iface, score=score, reasons=tuple(reasons))


def rank_interfaces(interfaces: list[WifiInterface]) -> list[ScoredInterface]:
    """Devuelve las interfaces ordenadas de mejor a peor puntuación.

    En caso de empate se prioriza la que soporta monitor y, luego, el nombre
    (orden estable y reproducible).
    """
    scored = [score_interface(i) for i in interfaces]
    scored.sort(
        key=lambda s: (s.score, s.interface.supports_monitor, s.interface.name),
        reverse=True,
    )
    return scored


def select_best(interfaces: list[WifiInterface]) -> WifiInterface | None:
    """Devuelve la mejor interfaz que soporte modo monitor, o ``None``."""
    for scored in rank_interfaces(interfaces):
        if scored.interface.supports_monitor:
            return scored.interface
    return None
