"""Wrapper de kismet (detector/sniffer 802.11 pasivo).

kismet es un servicio interactivo con interfaz web; WIRON construye la
invocación con la fuente (interfaz) y la lanza en primer plano.
"""

from __future__ import annotations

from wiron.core.validators import validate_interface
from wiron.modules.base import ToolWrapper


class Kismet(ToolWrapper):
    """Orquesta kismet."""

    binary = "kismet"
    apt_package = "kismet"
    version_flag = "--version"

    @staticmethod
    def build_argv(interface: str, *, extra: list[str] | None = None) -> list[str]:
        """Construye la invocación de kismet con la interfaz como fuente."""
        argv = ["kismet", "-c", validate_interface(interface)]
        if extra:
            argv += extra
        return argv

    def build_launch_command(self, interface: str) -> list[str]:
        """Prepara (sin ejecutar) el comando de lanzamiento de kismet."""
        self.require()
        return self.build_argv(interface)
