"""Modelos de datos de WIRON.

Dataclasses inmutables (o casi) que representan el estado observado del sistema.
Mantenerlas puras (sin lógica de I/O) facilita el testeo y el paso de datos a la
UI sin acoplarla a cómo se obtuvieron.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum


class InterfaceMode(StrEnum):
    """Modos de operación relevantes de una interfaz 802.11."""

    MANAGED = "managed"
    MONITOR = "monitor"
    AP = "AP"
    MESH = "mesh"
    UNKNOWN = "unknown"

    @classmethod
    def from_iw(cls, value: str) -> InterfaceMode:
        """Normaliza el tipo reportado por ``iw`` a un :class:`InterfaceMode`."""
        v = (value or "").strip().lower()
        mapping = {
            "managed": cls.MANAGED,
            "monitor": cls.MONITOR,
            "ap": cls.AP,
            "mesh point": cls.MESH,
            "mesh": cls.MESH,
        }
        return mapping.get(v, cls.UNKNOWN)


class Band(StrEnum):
    """Bandas de frecuencia soportadas."""

    BAND_24 = "2.4GHz"
    BAND_5 = "5GHz"
    BAND_6 = "6GHz"


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Resultado estructurado de ejecutar un comando del sistema."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_s: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass(slots=True)
class WifiInterface:
    """Representa una interfaz WiFi detectada y sus capacidades.

    Las capacidades (``supports_monitor``, ``channels``, ...) provienen de
    ``iw phy`` y pueden estar vacías si no se pudieron determinar; nunca se
    asume una capacidad que no fue observada.
    """

    name: str
    phy: str | None = None
    driver: str | None = None
    chipset: str | None = None
    mac: str | None = None
    mode: InterfaceMode = InterfaceMode.UNKNOWN
    is_up: bool = False
    is_usb: bool = False
    supports_monitor: bool = False
    supports_injection: bool | None = None  # None = desconocido (no testeado)
    injection_likely: bool = False  # pista por driver; NO sustituye a un test real
    bands: tuple[Band, ...] = ()
    channels: tuple[int, ...] = ()
    txpower_dbm: float | None = None

    @property
    def is_monitor(self) -> bool:
        return self.mode is InterfaceMode.MONITOR

    @property
    def injection_label(self) -> str:
        """Etiqueta corta de inyección para la UI (tablas, reporte).

        Prioriza el resultado de un test real (``supports_injection``). Si aún
        no se ha probado, devuelve ``"probable"`` cuando el driver tiene buena
        reputación (``injection_likely``) o ``"?"`` si no hay pistas. La pista
        por driver nunca se presenta como una certeza: solo orienta al operador
        antes de correr ``aireplay-ng --test``.
        """
        if self.supports_injection is True:
            return "sí"
        if self.supports_injection is False:
            return "no"
        return "probable" if self.injection_likely else "?"

    @property
    def supports_5ghz(self) -> bool:
        return Band.BAND_5 in self.bands or Band.BAND_6 in self.bands


@dataclass(slots=True)
class MonitorResult:
    """Resultado de una operación de cambio de modo (monitor/managed)."""

    success: bool
    interface: str
    previous_mode: InterfaceMode
    new_mode: InterfaceMode
    method: str  # "iw" | "airmon-ng"
    message: str = ""
    killed_processes: tuple[str, ...] = ()


@dataclass(slots=True)
class Network:
    """Una red (BSS) observada durante un escaneo."""

    bssid: str
    ssid: str = ""
    channel: int | None = None
    frequency_mhz: int | None = None
    signal_dbm: int | None = None
    encryption: str = ""
    cipher: str = ""
    authentication: str = ""
    wps: bool = False
    clients: list[str] = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def is_open(self) -> bool:
        enc = self.encryption.upper()
        return enc in {"", "OPN", "OPEN"}
