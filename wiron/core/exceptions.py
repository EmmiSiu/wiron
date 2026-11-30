"""Jerarquía de excepciones de WIRON.

Todas las excepciones propias heredan de :class:`WironError`, de modo que la
capa de UI puede capturar un único tipo base y mostrar mensajes claros al
usuario sin filtrar trazas crudas.
"""

from __future__ import annotations


class WironError(Exception):
    """Excepción base de todos los errores controlados de WIRON."""


class CommandError(WironError):
    """Un comando del sistema falló (código de salida distinto de cero,
    timeout, o binario inexistente)."""

    def __init__(
        self,
        message: str,
        *,
        argv: list[str] | None = None,
        returncode: int | None = None,
        stderr: str | None = None,
    ) -> None:
        super().__init__(message)
        self.argv = argv or []
        self.returncode = returncode
        self.stderr = stderr


class ToolNotAvailableError(WironError):
    """Se solicitó una herramienta externa que no está instalada en el sistema."""

    def __init__(self, tool: str, *, hint: str | None = None) -> None:
        msg = f"La herramienta '{tool}' no está disponible en el PATH."
        if hint:
            msg += f" {hint}"
        super().__init__(msg)
        self.tool = tool


class InterfaceNotFoundError(WironError):
    """No se encontró la interfaz WiFi solicitada."""


class MonitorModeError(WironError):
    """No se pudo activar o desactivar el modo monitor en la interfaz."""


class AuthorizationError(WironError):
    """Una acción potencialmente intrusiva se bloqueó por falta de autorización
    explícita (alcance del engagement)."""
