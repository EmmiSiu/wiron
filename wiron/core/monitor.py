"""Activación, desactivación y restauración del modo monitor.

Se ofrecen dos métodos:

- ``iw``        : ``ip link down`` → ``iw set type monitor`` → ``ip link up``.
                  Es el preferido porque conserva el nombre de la interfaz
                  (no crea ``wlan0mon``) y es predecible.
- ``airmon-ng`` : fallback que delega en la suite aircrack-ng. Puede renombrar
                  la interfaz (p. ej. ``wlan0`` → ``wlan0mon``), lo cual se
                  detecta parseando su salida.

Siempre se verifica el estado final leyendo ``iw dev <if> info`` en lugar de
confiar en el código de salida, porque algunos drivers devuelven 0 aun cuando
el cambio de modo no se aplicó.
"""

from __future__ import annotations

import logging
import re

from wiron.core.exceptions import MonitorModeError
from wiron.core.models import InterfaceMode, MonitorResult
from wiron.core.shell import CommandRunner, default_runner

logger = logging.getLogger(__name__)

_TYPE_INFO_RE = re.compile(r"^\s*type\s+(?P<type>.+?)\s*$", re.MULTILINE)
# "... on [phy0]wlan0mon)" → captura el nombre de la nueva interfaz monitor.
_AIRMON_NEWIF_RE = re.compile(r"on\s+\[[^\]]+\](?P<name>\S+?)\)")
_AIRMON_PROC_RE = re.compile(r"^\s*\d+\s+(?P<name>\S+)\s*$", re.MULTILINE)

# Procesos que interfieren con el modo monitor y que airmon-ng suele matar.
INTERFERING_HINTS = ("NetworkManager", "wpa_supplicant", "dhclient", "avahi")


class MonitorManager:
    """Gestiona el ciclo de vida del modo monitor de una interfaz."""

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._runner = runner or default_runner()

    @property
    def _dry_run(self) -> bool:
        return bool(getattr(self._runner, "dry_run", False))

    # ------------------------------------------------------------------ #
    #  Consulta de estado
    # ------------------------------------------------------------------ #
    def current_mode(self, interface: str) -> InterfaceMode:
        """Lee el modo actual de la interfaz con ``iw dev <if> info``."""
        res = self._runner.run(["iw", "dev", interface, "info"])
        match = _TYPE_INFO_RE.search(res.stdout)
        if not match:
            return InterfaceMode.UNKNOWN
        return InterfaceMode.from_iw(match.group("type"))

    # ------------------------------------------------------------------ #
    #  Activar modo monitor
    # ------------------------------------------------------------------ #
    def enable_monitor(
        self,
        interface: str,
        *,
        method: str = "iw",
        kill_interfering: bool = False,
    ) -> MonitorResult:
        """Pone ``interface`` en modo monitor.

        Parameters
        ----------
        method:
            ``"iw"`` (por defecto) o ``"airmon-ng"``.
        kill_interfering:
            Si es ``True``, intenta detener procesos que interfieren
            (NetworkManager, wpa_supplicant...) antes de cambiar el modo.
            Es disruptivo para la conectividad del host, por eso es opt-in.
        """
        previous = self.current_mode(interface)
        if previous is InterfaceMode.MONITOR:
            return MonitorResult(
                success=True,
                interface=interface,
                previous_mode=previous,
                new_mode=previous,
                method=method,
                message="La interfaz ya estaba en modo monitor.",
            )

        killed: tuple[str, ...] = ()
        if kill_interfering:
            killed = self._kill_interfering()

        if method == "airmon-ng":
            return self._enable_via_airmon(interface, previous, killed)
        return self._enable_via_iw(interface, previous, killed)

    def _enable_via_iw(
        self,
        interface: str,
        previous: InterfaceMode,
        killed: tuple[str, ...],
    ) -> MonitorResult:
        self._runner.run(["ip", "link", "set", interface, "down"], check=True)
        self._runner.run(["iw", "dev", interface, "set", "type", "monitor"], check=True)
        self._runner.run(["ip", "link", "set", interface, "up"], check=True)

        if self._dry_run:
            return MonitorResult(
                success=True,
                interface=interface,
                previous_mode=previous,
                new_mode=InterfaceMode.MONITOR,
                method="iw",
                killed_processes=killed,
                message="(dry-run)",
            )

        final = self.current_mode(interface)
        if final is not InterfaceMode.MONITOR:
            raise MonitorModeError(
                f"No se pudo activar modo monitor en {interface} vía iw "
                f"(modo resultante: {final.value})."
            )
        logger.info("Modo monitor activado en %s (método iw)", interface)
        return MonitorResult(
            success=True,
            interface=interface,
            previous_mode=previous,
            new_mode=final,
            method="iw",
            killed_processes=killed,
        )

    def _enable_via_airmon(
        self,
        interface: str,
        previous: InterfaceMode,
        killed: tuple[str, ...],
    ) -> MonitorResult:
        res = self._runner.run(["airmon-ng", "start", interface], check=True)
        match = _AIRMON_NEWIF_RE.search(res.stdout)
        new_iface = match.group("name") if match else interface
        if self._dry_run:
            return MonitorResult(
                success=True,
                interface=new_iface,
                previous_mode=previous,
                new_mode=InterfaceMode.MONITOR,
                method="airmon-ng",
                killed_processes=killed,
                message="(dry-run)",
            )
        final = self.current_mode(new_iface)
        if final is not InterfaceMode.MONITOR:
            raise MonitorModeError(
                f"airmon-ng no dejó {new_iface} en modo monitor "
                f"(modo resultante: {final.value})."
            )
        logger.info("Modo monitor activado en %s (método airmon-ng)", new_iface)
        return MonitorResult(
            success=True,
            interface=new_iface,
            previous_mode=previous,
            new_mode=final,
            method="airmon-ng",
            killed_processes=killed,
            message=(
                f"Interfaz renombrada {interface} → {new_iface}" if new_iface != interface else ""
            ),
        )

    # ------------------------------------------------------------------ #
    #  Desactivar / restaurar modo managed
    # ------------------------------------------------------------------ #
    def disable_monitor(self, interface: str, *, method: str = "iw") -> MonitorResult:
        """Devuelve ``interface`` a modo ``managed``."""
        previous = self.current_mode(interface)

        if method == "airmon-ng":
            self._runner.run(["airmon-ng", "stop", interface], check=False)
            # Tras airmon-ng stop la interfaz suele recuperar su nombre base.
            target = interface[:-3] if interface.endswith("mon") else interface
        else:
            self._runner.run(["ip", "link", "set", interface, "down"], check=True)
            self._runner.run(["iw", "dev", interface, "set", "type", "managed"], check=True)
            self._runner.run(["ip", "link", "set", interface, "up"], check=True)
            target = interface

        if self._dry_run:
            return MonitorResult(
                success=True,
                interface=target,
                previous_mode=previous,
                new_mode=InterfaceMode.MANAGED,
                method=method,
                message="(dry-run)",
            )

        final = self.current_mode(target)
        success = final is InterfaceMode.MANAGED
        if success:
            logger.info("Interfaz %s restaurada a modo managed", target)
        return MonitorResult(
            success=success,
            interface=target,
            previous_mode=previous,
            new_mode=final,
            method=method,
        )

    # ------------------------------------------------------------------ #
    #  Procesos interferentes
    # ------------------------------------------------------------------ #
    def _kill_interfering(self) -> tuple[str, ...]:
        """Detiene procesos que interfieren con el modo monitor vía airmon-ng."""
        names: list[str] = []
        try:
            check = self._runner.run(["airmon-ng", "check"])
            for m in _AIRMON_PROC_RE.finditer(check.stdout):
                name = m.group("name")
                if any(hint.lower() in name.lower() for hint in INTERFERING_HINTS):
                    names.append(name)
            self._runner.run(["airmon-ng", "check", "kill"], check=False)
        except Exception as exc:  # noqa: BLE001 - best-effort
            logger.warning("No se pudo ejecutar 'airmon-ng check kill': %s", exc)
        return tuple(names)
