"""Flujo guiado de primer uso: de 0 a handshake/PMKID.

Orquesta los pasos del Sprint 4 en una secuencia con chequeos y mensajes
claros: ``doctor`` → selección de interfaz → modo monitor → prueba de inyección
→ (si hay autorización) captura PMKID + crack → reporte.

La lógica se separa de la presentación mediante un callback ``emit(paso, estado,
detalle)``, de modo que es testeable con un runner inyectado y previsualizable
con ``--dry-run``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from wiron.authorization import is_acknowledged
from wiron.core.preflight import Severity, summarize
from wiron.modules.hashcat import CrackResult
from wiron.reporting import EngagementReport
from wiron.services import WironService

Emit = Callable[[str, str, str], None]


@dataclass(slots=True)
class QuickstartOutcome:
    """Resultado del flujo guiado."""

    steps: list[tuple[str, str, str]] = field(default_factory=list)
    monitor_interface: str | None = None
    injection_working: bool | None = None
    credentials: list[CrackResult] = field(default_factory=list)
    report_paths: list[Path] = field(default_factory=list)
    aborted: bool = False


def run_quickstart(
    service: WironService,
    *,
    interface: str | None = None,
    wordlist: str = "rockyou.txt",
    duration_s: float = 60.0,
    channel: int | None = None,
    do_attack: bool = True,
    emit: Emit | None = None,
) -> QuickstartOutcome:
    """Ejecuta el flujo guiado de primer uso y devuelve su resultado."""
    outcome = QuickstartOutcome()

    def step(name: str, status: str, detail: str = "") -> None:
        outcome.steps.append((name, status, detail))
        if emit is not None:
            emit(name, status, detail)

    # 1. Preflight ------------------------------------------------------- #
    checks = service.doctor()
    worst = summarize(checks)
    if worst is Severity.ERROR:
        failed = [c.name for c in checks if c.severity is Severity.ERROR]
        step("doctor", "error", f"Errores: {', '.join(failed)}. Resuélvelos primero.")
        outcome.aborted = True
        return outcome
    step("doctor", "ok", f"Sin errores (peor severidad: {worst.value}).")

    # 2. Selección de interfaz ------------------------------------------ #
    if interface:
        target = interface
    else:
        best = service.best_interface()
        if best is None:
            step("interfaz", "error", "Ninguna interfaz soporta modo monitor.")
            outcome.aborted = True
            return outcome
        target = best.name
    step("interfaz", "ok", target)

    # 3. Modo monitor ---------------------------------------------------- #
    mon = service.enable_monitor(target, kill_interfering=True)
    if not mon.success:
        step("monitor", "error", f"No se pudo activar monitor en {target}.")
        outcome.aborted = True
        return outcome
    outcome.monitor_interface = mon.interface
    step("monitor", "ok", f"{mon.interface} en modo monitor. {mon.message}".strip())

    # 4. Prueba de inyección -------------------------------------------- #
    injection = service.test_injection(mon.interface)
    outcome.injection_working = injection.working
    step(
        "inyeccion",
        "ok" if injection.working else "warn",
        "Inyección confirmada." if injection.working else "Inyección no confirmada.",
    )

    # 5. Ataque (requiere autorización) --------------------------------- #
    if not do_attack:
        step("ataque", "skip", "Omitido (--no-attack).")
        return outcome
    if not is_acknowledged():
        step(
            "ataque",
            "skip",
            "Define WIRON_I_HAVE_AUTHORIZATION=yes y scope.yml para capturar/atacar.",
        )
        return outcome

    result = service.pmkid_attack(
        mon.interface, wordlist, duration_s=duration_s, channel=channel
    )
    outcome.credentials = result.credentials
    step("pmkid", "ok" if result.credentials else "warn", result.message)

    # 6. Reporte --------------------------------------------------------- #
    report = EngagementReport(
        authorized=True,
        scope_defined=service.scope().defined,
        interfaces=service.list_interfaces(),
        credentials=result.credentials,
        captures=[str(result.pcapng)] if result.pcapng else [],
        injection=injection,
    )
    outcome.report_paths = service.write_report(report)
    step("reporte", "ok", ", ".join(str(p) for p in outcome.report_paths))
    return outcome
