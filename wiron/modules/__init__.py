"""Wrappers finos sobre herramientas externas de pentesting WiFi.

WIRON **no reimplementa** las herramientas: las orquesta. Cada módulo de este
paquete envuelve un binario de Kali/Debian (aircrack-ng, wifite, hashcat, ...),
comprobando su disponibilidad y construyendo invocaciones seguras a través de
:mod:`wiron.core.shell`.
"""

from __future__ import annotations

from wiron.modules.base import ToolWrapper
from wiron.modules.catalog import TOOL_CATALOG, ToolInfo

__all__ = ["TOOL_CATALOG", "ToolInfo", "ToolWrapper"]
