"""Chequeos de preflight (``wiron doctor``).

Verifica, antes de operar, las condiciones típicas que hacen fallar un primer
arranque: privilegios, herramientas base, interfaces, bloqueo por ``rfkill``,
procesos que interfieren con el modo monitor, herramientas del catálogo,
wordlists y versión de hcxdumptool.

Cada chequeo captura sus propios errores y devuelve un :class:`CheckResult`, de
modo que ``doctor`` nunca se rompe: informa.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from enum import StrEnum

from wiron.config import Config
from wiron.core.interfaces import InterfaceDetector
from wiron.core.shell import CommandRunner, default_runner
from wiron.core.wordlists import list_wordlists
from wiron.modules.catalog import TOOL_CATALOG
from wiron.modules.hcxdumptool import flag_for_version, parse_version

logger = logging.getLogger(__name__)


class Severity(StrEnum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    ERROR = "error"


@dataclass(slots=True, frozen=True)
class CheckResult:
    """Resultado de un chequeo individual."""

    name: str
    severity: Severity
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.severity in (Severity.OK, Severity.INFO)


@dataclass(slots=True, frozen=True)
class RfkillDevice:
    name: str
    type: str
    soft_blocked: bool
    hard_blocked: bool


def parse_rfkill(text: str) -> list[RfkillDevice]:
    """Parsea la salida de ``rfkill list`` (puro, testeable)."""
    devices: list[RfkillDevice] = []
    name = kind = ""
    soft = hard = False
    header = re.compile(r"^\s*\d+:\s*(?P<name>[^:]+):\s*(?P<type>.+?)\s*$")

    def flush() -> None:
        if name:
            devices.append(RfkillDevice(name, kind, soft, hard))

    for line in text.splitlines():
        m = header.match(line)
        if m:
            flush()
            name = m.group("name").strip()
            kind = m.group("type").strip()
            soft = hard = False
            continue
        low = line.strip().lower()
        if low.startswith("soft blocked:"):
            soft = low.endswith("yes")
        elif low.startswith("hard blocked:"):
            hard = low.endswith("yes")
    flush()
    return devices


class Doctor:
    """Ejecuta los chequeos de preflight."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        config: Config | None = None,
        detector: InterfaceDetector | None = None,
    ) -> None:
        self._runner = runner or default_runner()
        self._config = config
        self._detector = detector or InterfaceDetector(runner=self._runner)

    def run_all(self) -> list[CheckResult]:
        return [
            self._check_root(),
            self._check_binary("iw"),
            self._check_binary("ip"),
            self._check_interfaces(),
            self._check_rfkill(),
            self._check_interfering(),
            self._check_tools(),
            self._check_wordlists(),
            self._check_hcxdumptool(),
        ]

    # ------------------------------------------------------------------ #
    #  Chequeos
    # ------------------------------------------------------------------ #
    def _check_root(self) -> CheckResult:
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:
            return CheckResult("Privilegios root", Severity.INFO, "No aplica en este SO.")
        if geteuid() == 0:
            return CheckResult("Privilegios root", Severity.OK, "Ejecutando como root.")
        return CheckResult(
            "Privilegios root",
            Severity.WARN,
            "El modo monitor y la captura requieren root (usa sudo).",
        )

    def _check_binary(self, binary: str) -> CheckResult:
        if self._runner.which(binary) is not None:
            return CheckResult(f"Binario {binary}", Severity.OK, "Disponible.")
        return CheckResult(f"Binario {binary}", Severity.ERROR, f"Falta '{binary}'.")

    def _check_interfaces(self) -> CheckResult:
        try:
            ifaces = self._detector.detect()
        except Exception as exc:  # noqa: BLE001
            return CheckResult("Interfaces WiFi", Severity.ERROR, f"No se pudieron detectar: {exc}")
        if not ifaces:
            return CheckResult("Interfaces WiFi", Severity.WARN, "No se detectó ninguna.")
        monitor = [i.name for i in ifaces if i.supports_monitor]
        detail = f"{len(ifaces)} detectada(s); con monitor: {', '.join(monitor) or 'ninguna'}."
        sev = Severity.OK if monitor else Severity.WARN
        return CheckResult("Interfaces WiFi", sev, detail)

    def _check_rfkill(self) -> CheckResult:
        if self._runner.which("rfkill") is None:
            return CheckResult("rfkill", Severity.INFO, "rfkill no instalado.")
        try:
            res = self._runner.run(["rfkill", "list"])
        except Exception as exc:  # noqa: BLE001
            return CheckResult("rfkill", Severity.INFO, f"No se pudo consultar: {exc}")
        blocked = [
            d.name
            for d in parse_rfkill(res.stdout)
            if (d.soft_blocked or d.hard_blocked) and "bluetooth" not in d.type.lower()
        ]
        if blocked:
            return CheckResult(
                "rfkill",
                Severity.WARN,
                f"Bloqueado(s): {', '.join(blocked)}. Ejecuta: rfkill unblock wifi",
            )
        return CheckResult("rfkill", Severity.OK, "Sin bloqueos de WiFi.")

    def _check_interfering(self) -> CheckResult:
        running: list[str] = []
        if self._runner.which("pgrep") is None:
            return CheckResult("Procesos interferentes", Severity.INFO, "pgrep no disponible.")
        for proc in ("NetworkManager", "wpa_supplicant"):
            try:
                res = self._runner.run(["pgrep", "-x", proc])
            except Exception:  # noqa: BLE001, S112
                continue
            if res.stdout.strip():
                running.append(proc)
        if running:
            return CheckResult(
                "Procesos interferentes",
                Severity.WARN,
                f"Activos: {', '.join(running)}. Usa 'monitor start --kill'.",
            )
        return CheckResult("Procesos interferentes", Severity.OK, "Ninguno activo.")

    def _check_tools(self) -> CheckResult:
        installed = [t for t in TOOL_CATALOG if self._runner.which(t.binary) is not None]
        detail = f"{len(installed)}/{len(TOOL_CATALOG)} herramientas instaladas."
        sev = Severity.OK if len(installed) >= len(TOOL_CATALOG) // 2 else Severity.WARN
        return CheckResult("Herramientas", sev, detail)

    def _check_wordlists(self) -> CheckResult:
        if self._config is None:
            return CheckResult("Wordlists", Severity.INFO, "Config no disponible.")
        wls = list_wordlists(self._config)
        if wls:
            return CheckResult("Wordlists", Severity.OK, f"{len(wls)} disponible(s).")
        return CheckResult(
            "Wordlists", Severity.WARN, "Ninguna. Añade una en wordlists/ (p. ej. rockyou.txt)."
        )

    def _check_hcxdumptool(self) -> CheckResult:
        if self._runner.which("hcxdumptool") is None:
            return CheckResult("hcxdumptool", Severity.INFO, "No instalado (opcional para PMKID).")
        try:
            res = self._runner.run(["hcxdumptool", "--version"])
        except Exception as exc:  # noqa: BLE001
            return CheckResult("hcxdumptool", Severity.INFO, f"No se pudo consultar versión: {exc}")
        version = parse_version(res.stdout + "\n" + res.stderr)
        flag = flag_for_version(version)
        ver_str = f"{version[0]}.{version[1]}" if version else "desconocida"
        return CheckResult(
            "hcxdumptool", Severity.OK, f"Versión {ver_str}; flag de salida: {flag}."
        )


def summarize(results: list[CheckResult]) -> Severity:
    """Devuelve la severidad máxima del conjunto de chequeos."""
    order = {Severity.OK: 0, Severity.INFO: 1, Severity.WARN: 2, Severity.ERROR: 3}
    worst = max(results, key=lambda r: order[r.severity], default=None)
    return worst.severity if worst else Severity.OK
