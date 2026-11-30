"""Clase base para los wrappers de herramientas externas."""

from __future__ import annotations

import logging

from wiron.core.exceptions import ToolNotAvailableError
from wiron.core.shell import CommandRunner, default_runner

logger = logging.getLogger(__name__)


class ToolWrapper:
    """Base común para envolver una herramienta externa.

    Subclases deben definir :attr:`binary` (nombre del ejecutable). La clase
    ofrece comprobación de disponibilidad y consulta de versión, y un acceso
    al runner inyectado para construir invocaciones.
    """

    #: Nombre del ejecutable en el PATH (definir en subclases).
    binary: str = ""
    #: Paquete apt sugerido (para mensajes de ayuda cuando falta).
    apt_package: str = ""
    #: Argumento que imprime la versión (por defecto ``--version``).
    version_flag: str = "--version"

    def __init__(self, runner: CommandRunner | None = None) -> None:
        if not self.binary:
            raise ValueError(f"{type(self).__name__} no define 'binary'")
        self._runner = runner or default_runner()

    def is_available(self) -> bool:
        """``True`` si el binario principal está en el PATH."""
        return self.has(self.binary)

    def has(self, binary: str) -> bool:
        """``True`` si ``binary`` está en el PATH (para suites multi-binario)."""
        return self._runner.which(binary) is not None

    def require(self) -> None:
        """Lanza :class:`ToolNotAvailableError` si el binario principal falta."""
        self.require_binary(self.binary, self.apt_package)

    def require_binary(self, binary: str, apt_package: str = "") -> None:
        """Lanza :class:`ToolNotAvailableError` si ``binary`` no está disponible.

        En modo *dry-run* no se exige el binario: el objetivo es previsualizar los
        comandos aunque la herramienta no esté instalada en este host.
        """
        if getattr(self._runner, "dry_run", False):
            return
        if not self.has(binary):
            hint = f"Instálala con: sudo apt install {apt_package}" if apt_package else None
            raise ToolNotAvailableError(binary, hint=hint)

    def version(self) -> str | None:
        """Devuelve la primera línea de la salida de versión, o ``None``."""
        if not self.is_available():
            return None
        try:
            res = self._runner.run([self.binary, self.version_flag])
        except Exception as exc:  # noqa: BLE001
            logger.debug("No se pudo obtener versión de %s: %s", self.binary, exc)
            return None
        out = (res.stdout or res.stderr).strip()
        return out.splitlines()[0] if out else None
