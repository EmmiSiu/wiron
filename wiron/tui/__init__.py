"""Interfaz de usuario Textual de WIRON.

Depende de :mod:`wiron.services` y del núcleo; nunca al revés. Toda operación
bloqueante (detección, cambio de modo, escaneo) se ejecuta en un *worker* en
hilo para no congelar la interfaz.
"""

from __future__ import annotations

from wiron.tui.app import WironApp, run

__all__ = ["WironApp", "run"]
