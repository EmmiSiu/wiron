"""Detección y enriquecimiento de interfaces WiFi.

Combina varias fuentes para construir objetos :class:`WifiInterface` completos:

- ``iw dev``            → interfaces existentes, su phy, MAC y modo actual.
- ``iw phy <phy> info`` → capacidades (modo monitor, bandas, canales, potencia).
- ``/sys`` (sysfs)      → driver, bus USB, estado del enlace.
- mapa driver→chipset   → nombre legible del chipset y reputación de inyección.

Todas las dependencias de I/O (runner de comandos, lector de sysfs) se inyectan,
de modo que ``InterfaceDetector`` es completamente testeable sin hardware.
"""

from __future__ import annotations

import logging
import re

from wiron.core.capabilities import parse_phy_info
from wiron.core.models import InterfaceMode, WifiInterface
from wiron.core.shell import CommandRunner, default_runner
from wiron.core.sysfs import SysfsReader

logger = logging.getLogger(__name__)

# Drivers con buena reputación para inyección/modo monitor en auditoría.
# Se usa solo como *pista* para puntuar interfaces; NO sustituye a un test real
# de inyección (``aireplay-ng --test``).
DRIVER_CHIPSET: dict[str, str] = {
    "ath9k_htc": "Atheros AR9271 (ath9k_htc)",
    "ath9k": "Atheros (ath9k)",
    "carl9170": "Atheros AR9170 (carl9170)",
    "rtl8187": "Realtek RTL8187",
    "rtl8812au": "Realtek RTL8812AU",
    "rtl8814au": "Realtek RTL8814AU",
    "rtl88xxau": "Realtek 88XXAU",
    "8812au": "Realtek RTL8812AU",
    "rt2800usb": "Ralink RT2800",
    "mt7601u": "MediaTek MT7601U",
    "mt7612u": "MediaTek MT7612U",
    "mt76x2u": "MediaTek MT76x2U",
}

INJECTION_FRIENDLY_DRIVERS: frozenset[str] = frozenset(DRIVER_CHIPSET)

_PHY_RE = re.compile(r"^phy#(?P<num>\d+)")
_IFACE_RE = re.compile(r"^\s*Interface\s+(?P<name>\S+)")
_ADDR_RE = re.compile(r"^\s*addr\s+(?P<mac>[0-9a-fA-F:]{17})")
_TYPE_RE = re.compile(r"^\s*type\s+(?P<type>.+?)\s*$")


def is_injection_friendly_driver(driver: str | None) -> bool:
    """``True`` si el driver tiene buena reputación para inyección."""
    return bool(driver) and driver in INJECTION_FRIENDLY_DRIVERS


def parse_iw_dev(text: str) -> list[WifiInterface]:
    """Parsea la salida de ``iw dev`` en objetos :class:`WifiInterface` básicos.

    Solo rellena los campos directamente observables (nombre, phy, MAC, modo);
    las capacidades se añaden después en :meth:`InterfaceDetector.detect`.
    """
    interfaces: list[WifiInterface] = []
    current_phy: str | None = None
    current: WifiInterface | None = None

    def flush() -> None:
        nonlocal current
        if current is not None:
            interfaces.append(current)
            current = None

    for line in text.splitlines():
        phy_match = _PHY_RE.match(line)
        if phy_match:
            flush()
            current_phy = f"phy{phy_match.group('num')}"
            continue

        iface_match = _IFACE_RE.match(line)
        if iface_match:
            flush()
            current = WifiInterface(name=iface_match.group("name"), phy=current_phy)
            continue

        if current is None:
            continue

        addr_match = _ADDR_RE.match(line)
        if addr_match:
            current.mac = addr_match.group("mac").lower()
            continue

        type_match = _TYPE_RE.match(line)
        if type_match:
            current.mode = InterfaceMode.from_iw(type_match.group("type"))

    flush()
    return interfaces


class InterfaceDetector:
    """Detecta interfaces WiFi y las enriquece con capacidades y metadatos."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        sysfs: SysfsReader | None = None,
    ) -> None:
        self._runner = runner or default_runner()
        self._sysfs = sysfs or SysfsReader()

    def detect(self) -> list[WifiInterface]:
        """Devuelve la lista de interfaces WiFi detectadas y enriquecidas."""
        result = self._runner.run(["iw", "dev"], check=True)
        interfaces = parse_iw_dev(result.stdout)
        for iface in interfaces:
            self._enrich(iface)
        logger.info("Detectadas %d interfaces WiFi", len(interfaces))
        return interfaces

    def _enrich(self, iface: WifiInterface) -> None:
        # Capacidades del phy (modo monitor, bandas, canales, potencia).
        if iface.phy:
            try:
                info = self._runner.run(["iw", "phy", iface.phy, "info"])
                caps = parse_phy_info(info.stdout)
                iface.supports_monitor = caps.supports_monitor
                iface.bands = caps.bands
                iface.channels = caps.channels
                iface.txpower_dbm = caps.max_txpower_dbm
            except Exception as exc:  # noqa: BLE001 - best-effort, no debe romper
                logger.debug("No se pudieron leer capacidades de %s: %s", iface.phy, exc)

        # Metadatos de sysfs (driver, bus, estado, MAC de respaldo).
        driver = self._sysfs.driver(iface.name)
        iface.driver = driver
        iface.chipset = DRIVER_CHIPSET.get(driver or "", driver)
        # Pista temprana de inyección a partir del driver (solo orientativa; el
        # dato confirmado lo fija ``inject-test`` en ``supports_injection``).
        iface.injection_likely = is_injection_friendly_driver(driver)
        iface.is_usb = self._sysfs.is_usb(iface.name)
        iface.is_up = self._sysfs.operstate_up(iface.name)
        if iface.mac is None:
            iface.mac = self._sysfs.mac(iface.name)
