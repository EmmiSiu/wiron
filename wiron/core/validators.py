"""Validadores de entrada reutilizables.

Aunque :mod:`wiron.core.shell` ya evita la inyección de comandos (nunca usa
``shell=True`` y pasa ``argv`` como lista), validar los valores que provienen de
fuentes no confiables (un SSID/BSSID observado en el aire, una interfaz elegida
por el usuario) es defensa en profundidad y produce errores claros y tempranos.
"""

from __future__ import annotations

import re

_IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")
_BSSID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def validate_interface(name: str) -> str:
    """Valida un nombre de interfaz de red. Devuelve el nombre si es válido."""
    if not _IFACE_RE.match(name or ""):
        raise ValueError(f"Nombre de interfaz inválido: {name!r}")
    return name


def validate_bssid(bssid: str) -> str:
    """Valida una BSSID (MAC). Devuelve la BSSID en minúsculas."""
    if not _BSSID_RE.match(bssid or ""):
        raise ValueError(f"BSSID inválida: {bssid!r}")
    return bssid.lower()


def validate_channel(channel: int) -> int:
    """Valida un número de canal 802.11 plausible (1–196)."""
    if not isinstance(channel, int) or not (1 <= channel <= 196):
        raise ValueError(f"Canal fuera de rango: {channel!r}")
    return channel
