"""Parseo de capacidades de un *phy* 802.11 a partir de ``iw phy <phy> info``.

Determina qué modos soporta (en particular ``monitor``), qué bandas y canales
están disponibles y la potencia máxima observada. Todo es parseo puro de texto:
no ejecuta comandos, por lo que es trivialmente testeable con salidas de ``iw``
capturadas de hardware real.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from wiron.core.models import Band

_FREQ_RE = re.compile(
    r"\*\s*(?P<freq>\d+)\s*MHz\s*\[(?P<chan>\d+)\]\s*(?:\((?P<dbm>[\d.]+)\s*dBm\))?"
)


def _band_for_freq(freq_mhz: int) -> Band:
    if freq_mhz < 2500:
        return Band.BAND_24
    if freq_mhz < 5925:
        return Band.BAND_5
    return Band.BAND_6


@dataclass(slots=True)
class PhyCapabilities:
    """Capacidades derivadas de un phy."""

    supported_modes: frozenset[str] = frozenset()
    bands: tuple[Band, ...] = ()
    channels: tuple[int, ...] = ()
    max_txpower_dbm: float | None = None

    @property
    def supports_monitor(self) -> bool:
        return "monitor" in self.supported_modes


def parse_phy_info(text: str) -> PhyCapabilities:
    """Convierte la salida de ``iw phy <phy> info`` en :class:`PhyCapabilities`."""
    modes: set[str] = set()
    bands: set[Band] = set()
    channels: set[int] = set()
    max_dbm: float | None = None

    in_modes = False
    mode_indent = 0

    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip())

        # --- Bloque "Supported interface modes" ---
        if stripped.lower().startswith("supported interface modes"):
            in_modes = True
            mode_indent = indent
            continue
        if in_modes:
            # El bloque termina cuando aparece una línea con indentación menor o
            # igual que el encabezado (otra sección).
            if indent <= mode_indent:
                in_modes = False
            elif stripped.startswith("*"):
                mode = stripped.lstrip("* ").strip().lower()
                if mode:
                    modes.add(mode)
                continue

        # --- Frecuencias / canales (pueden aparecer en cualquier banda) ---
        m = _FREQ_RE.search(stripped)
        if m and "disabled" not in stripped.lower():
            freq = int(m.group("freq"))
            chan = int(m.group("chan"))
            channels.add(chan)
            bands.add(_band_for_freq(freq))
            if m.group("dbm"):
                dbm = float(m.group("dbm"))
                max_dbm = dbm if max_dbm is None else max(max_dbm, dbm)

    ordered_bands = tuple(b for b in (Band.BAND_24, Band.BAND_5, Band.BAND_6) if b in bands)
    return PhyCapabilities(
        supported_modes=frozenset(modes),
        bands=ordered_bands,
        channels=tuple(sorted(channels)),
        max_txpower_dbm=max_dbm,
    )
