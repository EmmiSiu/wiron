"""WIRON — Framework modular de auditoría WiFi para pruebas autorizadas.

El paquete está dividido en capas desacopladas para que la lógica sea
testeable de forma independiente de la interfaz:

- ``wiron.core``     : detección de adaptadores, modo monitor, utilidades de
                       sistema (ejecución segura de comandos, parseo de ``iw``).
- ``wiron.modules``  : *wrappers* finos sobre herramientas externas de Kali.
- ``wiron.tui``      : interfaz de usuario Textual (depende de core/modules,
                       nunca al revés).
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
