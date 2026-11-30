"""Wrapper de hcxpcapngtool (paquete hcxtools): conversión a formato 22000.

Convierte una captura ``.pcapng`` de hcxdumptool al formato de hash de hashcat
modo 22000 (``WPA*01``/``WPA*02``). Sin conversión no hay cracking con hashcat.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

# Líneas de resumen típicas: "PMKID(s) written... : 3" / "EAPOL pairs written...: 5"
_SUMMARY_RE = re.compile(r"(?P<label>[^\n:]+?)\s*:\s*(?P<count>\d+)\s*$", re.MULTILINE)


def parse_conversion_summary(text: str) -> dict[str, int]:
    """Extrae contadores (PMKID, EAPOL, ...) del resumen de hcxpcapngtool."""
    summary: dict[str, int] = {}
    for m in _SUMMARY_RE.finditer(text):
        label = m.group("label").strip().lower()
        if any(k in label for k in ("pmkid", "eapol", "hash", "written")):
            summary[label] = int(m.group("count"))
    return summary


class HcxTools(ToolWrapper):
    """Orquesta hcxpcapngtool."""

    binary = "hcxpcapngtool"
    apt_package = "hcxtools"
    version_flag = "--version"

    @staticmethod
    def build_argv(pcapng: str, out_22000: str, *, extra: list[str] | None = None) -> list[str]:
        """Construye la invocación de conversión (puro, testeable)."""
        argv = ["hcxpcapngtool", "-o", out_22000, pcapng]
        if extra:
            argv += extra
        return argv

    def convert(self, pcapng: Path | str, out_22000: Path | str | None = None) -> Path | None:
        """Convierte ``pcapng`` a formato 22000. Devuelve el fichero o ``None``.

        Devuelve ``None`` si la conversión no produjo hashes (captura sin
        PMKID/EAPOL utilizable).
        """
        self.require()
        src = Path(pcapng)
        dst = Path(out_22000) if out_22000 else src.with_suffix(".22000")
        argv = self.build_argv(str(src), str(dst))
        res = self._runner.run(argv, timeout=120)
        summary = parse_conversion_summary(res.stdout + "\n" + res.stderr)
        if summary:
            logger.info("Conversión hcxpcapngtool: %s", summary)
        if dst.is_file() and dst.stat().st_size > 0:
            return dst
        logger.warning("La conversión no produjo hashes 22000 desde %s", src)
        return None
