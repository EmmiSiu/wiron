"""Wrapper de wifite2.

wifite automatiza buena parte del flujo de auditoría (escaneo, captura de
handshake/PMKID, WPS y cracking básico). WIRON lo lanza con una configuración
coherente con su propio directorio de capturas y deja que wifite tome el
control de la terminal (es interactivo por diseño).
"""

from __future__ import annotations

import logging
from pathlib import Path

from wiron.core.validators import validate_interface
from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)


class Wifite(ToolWrapper):
    """Orquesta wifite2."""

    binary = "wifite"
    apt_package = "wifite"
    version_flag = "--help"

    @staticmethod
    def build_argv(
        interface: str,
        *,
        kill: bool = False,
        wps_only: bool = False,
        pmkid: bool = False,
        extra: list[str] | None = None,
    ) -> list[str]:
        """Construye la invocación de wifite (puro, testeable)."""
        argv = ["wifite", "--interface", validate_interface(interface)]
        if kill:
            argv.append("--kill")
        if wps_only:
            argv.append("--wps-only")
        if pmkid:
            argv.append("--pmkid")
        if extra:
            argv += extra
        return argv

    def build_launch_command(
        self,
        interface: str,
        *,
        kill: bool = False,
        wps_only: bool = False,
        pmkid: bool = False,
        captures_dir: Path | None = None,
    ) -> list[str]:
        """Prepara (pero no ejecuta) el comando de lanzamiento de wifite.

        wifite es interactivo y toma la terminal; por eso WIRON devuelve el
        comando para que la capa de UI lo lance en primer plano, en lugar de
        capturarlo con el runner bloqueante.
        """
        self.require()
        argv = self.build_argv(interface, kill=kill, wps_only=wps_only, pmkid=pmkid)
        extra: list[str] = []
        if captures_dir is not None:
            extra = ["--out", str(captures_dir)]
        return argv + extra
