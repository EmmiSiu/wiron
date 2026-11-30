"""Núcleo de WIRON: ejecución segura de comandos, detección de interfaces,
gestión de modo monitor y selección de la mejor interfaz.

Esta capa no importa nada de la UI. Depende solo de la biblioteca estándar
(más la abstracción de ejecución de comandos), de modo que puede ejecutarse y
testearse en cualquier entorno, incluso sin hardware WiFi.
"""

from __future__ import annotations

from wiron.core.exceptions import (
    CommandError,
    InterfaceNotFoundError,
    MonitorModeError,
    ToolNotAvailableError,
    WironError,
)
from wiron.core.models import (
    Band,
    CommandResult,
    InterfaceMode,
    MonitorResult,
    Network,
    WifiInterface,
)

__all__ = [
    "Band",
    "CommandError",
    "CommandResult",
    "InterfaceMode",
    "InterfaceNotFoundError",
    "MonitorModeError",
    "MonitorResult",
    "Network",
    "ToolNotAvailableError",
    "WifiInterface",
    "WironError",
]
