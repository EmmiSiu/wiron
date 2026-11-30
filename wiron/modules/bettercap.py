"""Wrapper de bettercap (reconocimiento y MITM en red).

bettercap es interactivo y toma la terminal; WIRON construye la invocación y la
lanza en primer plano (como wifite), en lugar de capturarla con el runner.
"""

from __future__ import annotations

from wiron.core.validators import validate_interface
from wiron.modules.base import ToolWrapper


class Bettercap(ToolWrapper):
    """Orquesta bettercap."""

    binary = "bettercap"
    apt_package = "bettercap"
    version_flag = "-version"

    @staticmethod
    def build_argv(
        interface: str,
        *,
        caplet: str | None = None,
        eval_cmds: str | None = None,
    ) -> list[str]:
        """Construye la invocación de bettercap (puro, testeable)."""
        argv = ["bettercap", "-iface", validate_interface(interface)]
        if caplet:
            argv += ["-caplet", caplet]
        if eval_cmds:
            argv += ["-eval", eval_cmds]
        return argv

    def build_launch_command(
        self,
        interface: str,
        *,
        caplet: str | None = None,
        eval_cmds: str | None = None,
    ) -> list[str]:
        """Prepara (sin ejecutar) el comando de lanzamiento de bettercap.

        ``caplet`` carga un archivo ``.cap``; ``eval_cmds`` inyecta comandos en
        línea (lo usan los caplets con nombre de WIRON). Pueden combinarse.
        """
        self.require()
        return self.build_argv(interface, caplet=caplet, eval_cmds=eval_cmds)
