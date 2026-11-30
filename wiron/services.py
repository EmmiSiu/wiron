"""Capa de servicios: API de alto nivel que consume la UI (TUI y CLI).

Mantener aquí la orquestación permite que la interfaz sea delgada y que toda la
lógica útil quede cubierta por tests sin depender de Textual ni de un TTY.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from wiron.aggregate import (
    EngagementSummary,
    aggregate_reports,
    load_reports,
    write_summary,
)
from wiron.authorization import EngagementScope, load_scope
from wiron.config import Config, load_config
from wiron.core.injection import InjectionTester, InjectionTestResult
from wiron.core.interfaces import InterfaceDetector
from wiron.core.models import MonitorResult, Network, WifiInterface
from wiron.core.monitor import MonitorManager
from wiron.core.preflight import CheckResult, Doctor
from wiron.core.selector import ScoredInterface, rank_interfaces, select_best
from wiron.core.shell import CommandRunner, default_runner
from wiron.core.wordlists import list_wordlists, resolve_wordlist
from wiron.modules.aircrack import AircrackSuite
from wiron.modules.bettercap import Bettercap
from wiron.modules.caplets import BettercapCaplet, get_caplet, list_caplets
from wiron.modules.catalog import TOOL_CATALOG, ToolInfo
from wiron.modules.hashcat import CrackResult, Hashcat
from wiron.modules.hcxdumptool import HcxDumptool
from wiron.modules.hcxtools import HcxTools
from wiron.modules.kismet import Kismet
from wiron.modules.macchanger import MacChanger
from wiron.modules.reaver import Reaver, WpsAttackResult
from wiron.modules.wash import Wash, WpsNetwork
from wiron.profiles import AttackProfile, list_profiles
from wiron.reporting import EngagementReport, write_report

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class PmkidAttackResult:
    """Resultado del pipeline PMKID → 22000 → crack."""

    pcapng: Path | None = None
    hashfile: Path | None = None
    credentials: list[CrackResult] = field(default_factory=list)
    message: str = ""


class WironService:
    """Fachada de operaciones de WIRON."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        config: Config | None = None,
    ) -> None:
        self._runner = runner or default_runner()
        self.config = config or load_config()
        self._detector = InterfaceDetector(runner=self._runner)
        self._monitor = MonitorManager(runner=self._runner)
        self._aircrack = AircrackSuite(runner=self._runner)
        self._hcxdump = HcxDumptool(runner=self._runner)
        self._hcxtools = HcxTools(runner=self._runner)
        self._hashcat = Hashcat(runner=self._runner)
        self._injection = InjectionTester(runner=self._runner)
        self._macchanger = MacChanger(runner=self._runner)
        self._bettercap = Bettercap(runner=self._runner)
        self._kismet = Kismet(runner=self._runner)
        self._reaver = Reaver(runner=self._runner)
        self._wash = Wash(runner=self._runner)
        # Caché de resultados de inyección por interfaz (los fija inject-test).
        self._injection_results: dict[str, bool] = {}

    # ------------------------------------------------------------------ #
    #  Preflight
    # ------------------------------------------------------------------ #
    def doctor(self) -> list[CheckResult]:
        """Ejecuta los chequeos de preflight (``wiron doctor``)."""
        return Doctor(
            runner=self._runner, config=self.config, detector=self._detector
        ).run_all()

    # ------------------------------------------------------------------ #
    #  Interfaces
    # ------------------------------------------------------------------ #
    def list_interfaces(self) -> list[WifiInterface]:
        ifaces = self._detector.detect()
        # Aplica resultados de inyección ya confirmados (vía inject-test).
        for iface in ifaces:
            if iface.name in self._injection_results:
                iface.supports_injection = self._injection_results[iface.name]
        return ifaces

    def rank_interfaces(self) -> list[ScoredInterface]:
        return rank_interfaces(self.list_interfaces())

    def best_interface(self) -> WifiInterface | None:
        return select_best(self.list_interfaces())

    # ------------------------------------------------------------------ #
    #  Modo monitor
    # ------------------------------------------------------------------ #
    def enable_monitor(
        self,
        interface: str,
        *,
        method: str = "iw",
        kill_interfering: bool = False,
    ) -> MonitorResult:
        return self._monitor.enable_monitor(
            interface, method=method, kill_interfering=kill_interfering
        )

    def disable_monitor(self, interface: str, *, method: str = "iw") -> MonitorResult:
        return self._monitor.disable_monitor(interface, method=method)

    # ------------------------------------------------------------------ #
    #  Herramientas (catálogo)
    # ------------------------------------------------------------------ #
    def tool_status(self) -> list[tuple[ToolInfo, bool]]:
        """Devuelve cada herramienta del catálogo y si está instalada."""
        return [(tool, self._runner.which(tool.binary) is not None) for tool in TOOL_CATALOG]

    # ------------------------------------------------------------------ #
    #  Escaneo
    # ------------------------------------------------------------------ #
    def scan(
        self,
        interface: str,
        *,
        duration_s: float = 20.0,
        channel: int | None = None,
    ) -> list[Network]:
        self.config.ensure_dirs()
        return self._aircrack.scan(
            interface,
            duration_s=duration_s,
            channel=channel,
            captures_dir=self.config.captures_dir,
        )

    # ------------------------------------------------------------------ #
    #  Wordlists
    # ------------------------------------------------------------------ #
    def list_wordlists(self) -> list[Path]:
        return list_wordlists(self.config)

    # ------------------------------------------------------------------ #
    #  Pipeline PMKID → 22000 → crack
    # ------------------------------------------------------------------ #
    def capture_pmkid(
        self,
        interface: str,
        *,
        duration_s: float = 60.0,
        channel: int | None = None,
    ) -> Path | None:
        self.config.ensure_dirs()
        return self._hcxdump.capture(
            interface,
            duration_s=duration_s,
            channel=channel,
            captures_dir=self.config.captures_dir,
        )

    def convert_capture(self, pcapng: Path) -> Path | None:
        return self._hcxtools.convert(pcapng)

    def crack_22000(self, hashfile: Path | str, wordlist: str) -> list[CrackResult]:
        wl = resolve_wordlist(wordlist, self.config)
        return self._hashcat.crack(str(hashfile), str(wl))

    def pmkid_attack(
        self,
        interface: str,
        wordlist: str,
        *,
        duration_s: float = 60.0,
        channel: int | None = None,
    ) -> PmkidAttackResult:
        """Ejecuta el pipeline completo: captura PMKID → convierte → crackea.

        **Requiere autorización** (la captura es intrusiva). La wordlist se
        resuelve antes de capturar para fallar temprano si no existe.
        """
        wl = resolve_wordlist(wordlist, self.config)
        pcapng = self.capture_pmkid(interface, duration_s=duration_s, channel=channel)
        if pcapng is None:
            return PmkidAttackResult(message="No se obtuvo captura con PMKID/handshake.")
        hashfile = self.convert_capture(pcapng)
        if hashfile is None:
            return PmkidAttackResult(
                pcapng=pcapng, message="La captura no contenía material convertible a 22000."
            )
        creds = self._hashcat.crack(str(hashfile), str(wl))
        if creds:
            msg = f"{len(creds)} credencial(es) recuperada(s)."
        else:
            msg = "Sin credenciales (prueba otra wordlist)."
        return PmkidAttackResult(
            pcapng=pcapng, hashfile=hashfile, credentials=creds, message=msg
        )

    # ------------------------------------------------------------------ #
    #  Alcance y deauth
    # ------------------------------------------------------------------ #
    def scope(self) -> EngagementScope:
        """Carga el alcance autorizado desde ``scope.yml`` (vacío si no existe)."""
        return load_scope(self.config.scope_file)

    def deauth(
        self,
        interface: str,
        bssid: str,
        *,
        count: int = 5,
        client: str | None = None,
    ) -> None:
        """Deauth controlado. Bloqueado sin autorización o fuera del alcance."""
        self._aircrack.deauth(
            interface, bssid, scope=self.scope(), count=count, client=client
        )

    # ------------------------------------------------------------------ #
    #  WPS: descubrimiento (wash) y ataque (reaver)
    # ------------------------------------------------------------------ #
    def wps_scan(
        self,
        interface: str,
        *,
        duration_s: float = 20.0,
        channel: int | None = None,
    ) -> list[WpsNetwork]:
        """Descubre APs con WPS habilitado con wash (no intrusivo, observación)."""
        return self._wash.scan(interface, duration_s=duration_s, channel=channel)

    def wps_attack(
        self,
        interface: str,
        bssid: str,
        *,
        channel: int | None = None,
        pixie_dust: bool = True,
        pin: str | None = None,
        timeout: float = 180.0,
    ) -> WpsAttackResult:
        """Ataque WPS con reaver. Bloqueado sin autorización o fuera del alcance."""
        return self._reaver.attack(
            interface,
            bssid,
            scope=self.scope(),
            channel=channel,
            pixie_dust=pixie_dust,
            pin=pin,
            timeout=timeout,
        )

    # ------------------------------------------------------------------ #
    #  Prueba de inyección
    # ------------------------------------------------------------------ #
    def test_injection(self, interface: str) -> InjectionTestResult:
        result = self._injection.test(interface)
        # Fija la capacidad de inyección confirmada para esta interfaz.
        self._injection_results[interface] = result.working
        return result

    # ------------------------------------------------------------------ #
    #  MAC (macchanger)
    # ------------------------------------------------------------------ #
    def show_mac(self, interface: str) -> dict[str, str]:
        return self._macchanger.show(interface)

    def change_mac(
        self, interface: str, *, mode: str = "random", mac: str | None = None
    ) -> str | None:
        return self._macchanger.change(interface, mode=mode, mac=mac)

    # ------------------------------------------------------------------ #
    #  Herramientas interactivas (recon) y perfiles
    # ------------------------------------------------------------------ #
    def bettercap_command(self, interface: str, *, caplet: str | None = None) -> list[str]:
        """Construye el comando de bettercap.

        Si ``caplet`` coincide con un caplet con nombre de WIRON, se traduce a
        sus comandos ``-eval``; en caso contrario se trata como una ruta de
        archivo ``.cap`` y se pasa tal cual (compatibilidad con rutas directas).
        """
        named = get_caplet(caplet, self.config.home) if caplet else None
        if named is not None:
            return self._bettercap.build_launch_command(
                interface, eval_cmds=named.eval_string()
            )
        return self._bettercap.build_launch_command(interface, caplet=caplet)

    def caplets(self) -> dict[str, BettercapCaplet]:
        """Devuelve los caplets de bettercap disponibles (integrados + YAML)."""
        return list_caplets(self.config.home)

    def kismet_command(self, interface: str) -> list[str]:
        return self._kismet.build_launch_command(interface)

    def profiles(self) -> dict[str, AttackProfile]:
        return list_profiles(self.config.home)

    # ------------------------------------------------------------------ #
    #  Reportes
    # ------------------------------------------------------------------ #
    def write_report(
        self, report: EngagementReport, *, formats: tuple[str, ...] = ("md", "json")
    ) -> list[Path]:
        self.config.ensure_dirs()
        return write_report(report, self.config.reports_dir, formats=formats)

    def aggregate_engagement(self) -> EngagementSummary:
        """Consolida todos los reportes ya escritos en un resumen del engagement."""
        return aggregate_reports(load_reports(self.config.reports_dir))

    def write_engagement_summary(
        self, *, formats: tuple[str, ...] = ("md", "json")
    ) -> tuple[EngagementSummary, list[Path]]:
        """Agrega los reportes del engagement y escribe el resumen. Devuelve ambos."""
        self.config.ensure_dirs()
        summary = self.aggregate_engagement()
        paths = write_summary(summary, self.config.reports_dir, formats=formats)
        return summary, paths
