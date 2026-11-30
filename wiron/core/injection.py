"""Prueba real de inyección de paquetes con ``aireplay-ng --test``.

Determinar si una interfaz puede inyectar no se puede saber con fiabilidad solo
por el driver: hay que probarlo. Este módulo ejecuta ``aireplay-ng --test`` y
parsea su salida para confirmar la capacidad y cuántos AP responden.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from wiron.core.shell import CommandRunner, default_runner
from wiron.core.validators import validate_interface

logger = logging.getLogger(__name__)

_FOUND_APS_RE = re.compile(r"Found\s+(\d+)\s+AP", re.IGNORECASE)
_PCT_RE = re.compile(r"(\d{1,3})\s*%")


@dataclass(slots=True, frozen=True)
class InjectionTestResult:
    """Resultado de una prueba de inyección."""

    interface: str
    working: bool
    responsive_aps: int | None = None
    best_percentage: int | None = None
    raw: str = ""


def parse_injection_test(interface: str, text: str) -> InjectionTestResult:
    """Parsea la salida de ``aireplay-ng --test`` (puro, testeable)."""
    working = "injection is working" in text.lower()

    aps = None
    m = _FOUND_APS_RE.search(text)
    if m:
        aps = int(m.group(1))

    best_pct = None
    percentages = [int(p) for p in _PCT_RE.findall(text) if int(p) <= 100]
    if percentages:
        best_pct = max(percentages)

    return InjectionTestResult(
        interface=interface,
        working=working,
        responsive_aps=aps,
        best_percentage=best_pct,
        raw=text,
    )


class InjectionTester:
    """Ejecuta la prueba de inyección sobre una interfaz en modo monitor."""

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._runner = runner or default_runner()

    def test(self, interface: str, *, timeout: float = 30.0) -> InjectionTestResult:
        """Ejecuta ``aireplay-ng --test`` en ``interface`` y devuelve el resultado.

        No se fuerza ``check``: ``aireplay-ng`` puede devolver un código distinto
        de cero cuando la inyección no funciona, lo cual es información válida,
        no un error de ejecución.
        """
        iface = validate_interface(interface)
        res = self._runner.run(["aireplay-ng", "--test", iface], timeout=timeout, check=False)
        result = parse_injection_test(iface, res.stdout + "\n" + res.stderr)
        logger.info(
            "Prueba de inyección en %s: working=%s, APs=%s",
            iface,
            result.working,
            result.responsive_aps,
        )
        return result
