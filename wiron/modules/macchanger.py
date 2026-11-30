"""Wrapper de macchanger: cambio/aleatorización de la MAC de la interfaz.

Cambiar la MAC requiere la interfaz caída; el wrapper gestiona el ciclo
``ip link down`` → ``macchanger`` → ``ip link up`` y parsea la MAC resultante.
"""

from __future__ import annotations

import logging
import re

from wiron.core.validators import validate_bssid, validate_interface
from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

_MAC_LINE_RE = re.compile(
    r"(?P<label>Current|Permanent|New)\s+MAC:\s*(?P<mac>(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})"
)


def parse_macchanger(text: str) -> dict[str, str]:
    """Extrae las MAC (current/permanent/new) de la salida de macchanger."""
    out: dict[str, str] = {}
    for m in _MAC_LINE_RE.finditer(text):
        out[m.group("label").lower()] = m.group("mac").lower()
    return out


class MacChanger(ToolWrapper):
    """Orquesta macchanger sobre una interfaz."""

    binary = "macchanger"
    apt_package = "macchanger"
    version_flag = "--version"

    @staticmethod
    def build_argv(interface: str, *, mode: str = "random", mac: str | None = None) -> list[str]:
        """Construye la invocación de macchanger (puro, testeable).

        ``mode``: ``random`` (-r), ``permanent`` (-p), ``show`` (-s) o
        ``set`` (-m <mac>, requiere ``mac``).
        """
        iface = validate_interface(interface)
        if mode == "random":
            return ["macchanger", "-r", iface]
        if mode == "permanent":
            return ["macchanger", "-p", iface]
        if mode == "show":
            return ["macchanger", "-s", iface]
        if mode == "set":
            if mac is None:
                raise ValueError("mode='set' requiere una MAC")
            return ["macchanger", "-m", validate_bssid(mac), iface]
        raise ValueError(f"Modo de macchanger desconocido: {mode!r}")

    def show(self, interface: str) -> dict[str, str]:
        """Devuelve la MAC actual y permanente de la interfaz."""
        self.require()
        res = self._runner.run(self.build_argv(interface, mode="show"))
        return parse_macchanger(res.stdout)

    def change(
        self,
        interface: str,
        *,
        mode: str = "random",
        mac: str | None = None,
    ) -> str | None:
        """Cambia la MAC (bajando/subiendo la interfaz). Devuelve la nueva MAC.

        ``mode``: ``random`` (por defecto), ``set`` (con ``mac``) o
        ``permanent`` (restaura la de fábrica).
        """
        self.require()
        iface = validate_interface(interface)
        argv = self.build_argv(interface, mode=mode, mac=mac)

        self._runner.run(["ip", "link", "set", iface, "down"], check=True)
        try:
            res = self._runner.run(argv, check=True)
        finally:
            self._runner.run(["ip", "link", "set", iface, "up"], check=False)

        parsed = parse_macchanger(res.stdout)
        new_mac = parsed.get("new") or parsed.get("current")
        logger.info("MAC de %s cambiada a %s (modo %s)", iface, new_mac, mode)
        return new_mac
