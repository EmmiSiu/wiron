"""Wrapper de hcxdumptool: captura de PMKID y handshakes.

hcxdumptool captura material PMKID/EAPOL hacia un fichero ``.pcapng`` que luego
``hcxpcapngtool`` convierte al formato 22000 de hashcat.

**Nota de versión:** las opciones de hcxdumptool han cambiado entre versiones
mayores. Este wrapper usa la sintaxis de la serie 6.3.x (la de Kali rolling):
``-i`` interfaz, ``-w`` fichero de salida pcapng, ``-c`` canal. El flag de salida
se expone como constante para ajustarlo si tu versión difiere.

Capturar PMKID implica interactuar activamente con los AP, por lo que se
considera una acción intrusiva y requiere declaración de autorización.
"""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path

from wiron.authorization import require_acknowledgement
from wiron.core.exceptions import CommandError
from wiron.core.validators import validate_channel, validate_interface
from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

# Flag de salida pcapng por defecto (serie 6.3.x). Antiguas usaban "-o".
DEFAULT_OUTPUT_FLAG = "-w"
_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(text: str) -> tuple[int, int] | None:
    """Extrae (major, minor) de la salida de ``hcxdumptool --version``."""
    m = _VERSION_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def flag_for_version(version: tuple[int, int] | None) -> str:
    """Devuelve el flag de salida pcapng según la versión de hcxdumptool."""
    if version is None:
        return DEFAULT_OUTPUT_FLAG
    return "-w" if version >= (6, 3) else "-o"


class HcxDumptool(ToolWrapper):
    """Orquesta hcxdumptool para capturar PMKID/handshakes."""

    binary = "hcxdumptool"
    apt_package = "hcxdumptool"
    version_flag = "--version"

    #: Flag de salida pcapng por defecto (6.3.x: ``-w``; antiguas: ``-o``).
    OUTPUT_FLAG = DEFAULT_OUTPUT_FLAG

    def resolve_output_flag(self) -> str:
        """Determina el flag de salida consultando la versión instalada.

        Si no se puede determinar, usa :attr:`OUTPUT_FLAG` como fallback.
        """
        try:
            res = self._runner.run([self.binary, "--version"])
            return flag_for_version(parse_version(res.stdout + "\n" + res.stderr))
        except Exception:  # noqa: BLE001 - best-effort, no debe romper la captura
            return self.OUTPUT_FLAG

    @staticmethod
    def build_argv(
        interface: str,
        output_pcapng: str,
        *,
        channel: int | None = None,
        output_flag: str = OUTPUT_FLAG,
        extra: list[str] | None = None,
    ) -> list[str]:
        """Construye la invocación de hcxdumptool (puro, testeable)."""
        argv = ["hcxdumptool", "-i", validate_interface(interface), output_flag, output_pcapng]
        if channel is not None:
            argv += ["-c", str(validate_channel(channel))]
        if extra:
            argv += extra
        return argv

    def capture(
        self,
        interface: str,
        *,
        duration_s: float = 60.0,
        channel: int | None = None,
        captures_dir: Path | None = None,
    ) -> Path | None:
        """Captura durante ``duration_s`` segundos. Devuelve el pcapng o ``None``.

        **Requiere autorización** (interacción activa con los AP). La captura se
        acota por tiempo: al expirar el timeout se termina el proceso y se
        devuelve el fichero generado si existe.
        """
        require_acknowledgement()
        self.require()
        out_dir = captures_dir or Path.cwd() / "captures"
        out_dir.mkdir(parents=True, exist_ok=True)
        pcapng = out_dir / f"capture_{int(time.time())}.pcapng"
        flag = self.resolve_output_flag()
        argv = self.build_argv(interface, str(pcapng), channel=channel, output_flag=flag)

        logger.warning("Iniciando captura AUTORIZADA con hcxdumptool en %s", interface)
        try:
            self._runner.run(argv, timeout=duration_s)
        except CommandError as exc:
            logger.debug("hcxdumptool finalizó (esperado por timeout): %s", exc)

        if pcapng.is_file() and pcapng.stat().st_size > 0:
            return pcapng
        logger.warning("hcxdumptool no generó captura utilizable en %s", pcapng)
        return None
