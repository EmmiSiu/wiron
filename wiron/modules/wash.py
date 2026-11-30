"""Wrapper de wash: descubrimiento de APs con WPS habilitado.

wash (de la suite reaver) escucha en una interfaz en modo monitor y lista los AP
que anuncian WPS, con su versión y si el *registrar* está bloqueado (lock). Es el
paso previo natural a ``wiron wps``: localizar objetivos WPS antes de atacarlos.

El parseo de la tabla de wash es puro (``parse_wash_output``) y testeable sin
ejecutar wash.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from wiron.core.validators import validate_channel, validate_interface
from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_LOCKED_VALUES = {"yes", "locked", "y"}


@dataclass(slots=True, frozen=True)
class WpsNetwork:
    """Un AP con WPS habilitado observado por wash."""

    bssid: str
    channel: int | None = None
    rssi: int | None = None
    wps_version: str = ""
    locked: bool = False
    ssid: str = ""


def _to_int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def parse_wash_output(text: str) -> list[WpsNetwork]:
    """Parsea la tabla de wash en una lista de :class:`WpsNetwork` (puro).

    Formato esperado por fila: ``BSSID  Ch  dBm  WPS  Lck  [ESSID...]``. Las
    líneas de cabecera/separador (que no empiezan por una MAC) se ignoran, y los
    BSSID repetidos se deduplican conservando la primera aparición.
    """
    nets: list[WpsNetwork] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 5 or not _MAC_RE.match(parts[0]):
            continue
        bssid = parts[0].lower()
        if bssid in seen:
            continue
        seen.add(bssid)
        nets.append(
            WpsNetwork(
                bssid=bssid,
                channel=_to_int(parts[1]),
                rssi=_to_int(parts[2]),
                wps_version=parts[3],
                locked=parts[4].strip().lower() in _LOCKED_VALUES,
                ssid=" ".join(parts[5:]) if len(parts) > 5 else "",
            )
        )
    return nets


class Wash(ToolWrapper):
    """Orquesta wash para descubrir APs con WPS."""

    binary = "wash"
    apt_package = "reaver"
    version_flag = "-h"

    @staticmethod
    def build_argv(
        interface: str,
        *,
        channel: int | None = None,
        extra: list[str] | None = None,
    ) -> list[str]:
        """Construye la invocación de wash (puro, testeable)."""
        argv = ["wash", "-i", validate_interface(interface)]
        if channel is not None:
            argv += ["-c", str(validate_channel(channel))]
        if extra:
            argv += extra
        return argv

    def scan(
        self,
        interface: str,
        *,
        duration_s: float = 20.0,
        channel: int | None = None,
    ) -> list[WpsNetwork]:
        """Escucha ``duration_s`` segundos y devuelve los AP con WPS observados."""
        self.require()
        argv = self.build_argv(interface, channel=channel)
        res = self._runner.run_timed(argv, duration_s)
        return parse_wash_output(res.stdout + "\n" + res.stderr)
