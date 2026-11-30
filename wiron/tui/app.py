"""Aplicación Textual de WIRON."""

from __future__ import annotations

from datetime import datetime

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, RichLog, Static

from wiron.authorization import is_acknowledged
from wiron.core.injection import InjectionTestResult
from wiron.core.models import Network, WifiInterface
from wiron.core.selector import ScoredInterface
from wiron.disclaimer import SHORT_BANNER
from wiron.modules.hashcat import CrackResult
from wiron.reporting import EngagementReport
from wiron.services import WironService
from wiron.tui.attack import AttackScreen


class WironApp(App):
    """TUI principal de WIRON."""

    CSS = """
    #banner {
        dock: top;
        height: 1;
        color: black;
        background: yellow;
        text-align: center;
        text-style: bold;
    }
    #main { height: 1fr; }
    #interfaces { width: 2fr; border: round $accent; }
    #log { width: 3fr; border: round $primary; }
    DataTable { height: 1fr; }
    """

    BINDINGS = [
        ("r", "refresh", "Refrescar"),
        ("m", "toggle_monitor", "Monitor on/off"),
        ("s", "scan", "Escanear"),
        ("i", "inject_test", "Test inyección"),
        ("a", "attack", "Ataques"),
        ("t", "tool_status", "Herramientas"),
        ("R", "report", "Reporte"),
        ("q", "quit", "Salir"),
    ]

    def __init__(self, service: WironService | None = None) -> None:
        super().__init__()
        self.service = service or WironService()
        self._rows: list[WifiInterface] = []
        # Estado de sesión acumulado para el reporte.
        self.session_networks: list[Network] = []
        self.session_credentials: list[CrackResult] = []
        self.session_captures: list[str] = []
        self.session_injection: InjectionTestResult | None = None

    # ------------------------------------------------------------------ #
    #  Estado de sesión (lo alimentan también las pantallas de ataque)
    # ------------------------------------------------------------------ #
    def record_capture(self, path: str) -> None:
        self.session_captures.append(path)

    def record_credential(self, cred: CrackResult) -> None:
        self.session_credentials.append(cred)

    # ------------------------------------------------------------------ #
    #  Composición de la interfaz
    # ------------------------------------------------------------------ #
    def compose(self) -> ComposeResult:
        yield Static(SHORT_BANNER, id="banner")
        yield Header(show_clock=True)
        with Horizontal(id="main"):
            with Vertical(id="interfaces"):
                yield Static("[b]Interfaces WiFi[/b]")
                yield DataTable(id="iface_table", cursor_type="row")
            with Vertical(id="log"):
                yield Static("[b]Registro[/b]")
                yield RichLog(id="output", highlight=True, markup=True, wrap=True)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#iface_table", DataTable)
        table.add_columns(
            "Interfaz", "Chipset/Driver", "Modo", "Monitor", "Inyección", "Bandas", "Score"
        )
        self.title = "WIRON"
        self.sub_title = "Auditoría WiFi autorizada"
        self._write_log("[dim]Bienvenido a WIRON. Pulsa [b]r[/b] para detectar interfaces.[/dim]")
        self._write_log(f"[yellow]{SHORT_BANNER}[/yellow]")
        self.action_refresh()

    # ------------------------------------------------------------------ #
    #  Utilidades de UI
    # ------------------------------------------------------------------ #
    def _write_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.query_one("#output", RichLog).write(f"[dim]{ts}[/dim] {message}")

    def _selected_interface(self) -> WifiInterface | None:
        table = self.query_one("#iface_table", DataTable)
        if not self._rows or table.cursor_row is None:
            return None
        if 0 <= table.cursor_row < len(self._rows):
            return self._rows[table.cursor_row]
        return None

    # ------------------------------------------------------------------ #
    #  Acciones (lanzan workers en hilo)
    # ------------------------------------------------------------------ #
    def action_refresh(self) -> None:
        self._write_log("Detectando interfaces…")
        self._worker_refresh()

    def action_toggle_monitor(self) -> None:
        iface = self._selected_interface()
        if iface is None:
            self._write_log("[red]No hay interfaz seleccionada.[/red]")
            return
        self._worker_toggle_monitor(iface.name, iface.is_monitor)

    def action_scan(self) -> None:
        iface = self._selected_interface()
        if iface is None:
            self._write_log("[red]Selecciona una interfaz (en modo monitor) para escanear.[/red]")
            return
        if not iface.is_monitor:
            self._write_log("[yellow]La interfaz no está en modo monitor (pulsa m).[/yellow]")
            return
        self._write_log(f"Escaneando en {iface.name} (20s)…")
        self._worker_scan(iface.name)

    def action_tool_status(self) -> None:
        self._worker_tool_status()

    def action_inject_test(self) -> None:
        iface = self._selected_interface()
        if iface is None:
            self._write_log("[red]Selecciona una interfaz (en modo monitor).[/red]")
            return
        if not iface.is_monitor:
            self._write_log("[yellow]La interfaz debe estar en modo monitor (pulsa m).[/yellow]")
            return
        self._write_log(f"Probando inyección en {iface.name}…")
        self._worker_inject_test(iface.name)

    def action_attack(self) -> None:
        iface = self._selected_interface()
        if iface is None:
            self._write_log("[red]Selecciona una interfaz (en modo monitor) para atacar.[/red]")
            return
        if not iface.is_monitor:
            self._write_log("[yellow]Activa el modo monitor antes de atacar (pulsa m).[/yellow]")
            return
        self.push_screen(AttackScreen(self.service, iface.name, self.service.scope()))

    def action_report(self) -> None:
        self._write_log("Generando reporte…")
        self._worker_report()

    # ------------------------------------------------------------------ #
    #  Workers (hilos; actualizan la UI vía call_from_thread)
    # ------------------------------------------------------------------ #
    @work(thread=True, exclusive=True, group="iface")
    def _worker_refresh(self) -> None:
        try:
            ranked = self.service.rank_interfaces()
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._write_log, f"[red]Error detectando interfaces: {exc}[/red]")
            return
        self.call_from_thread(self._render_interfaces, ranked)

    @work(thread=True, group="monitor")
    def _worker_toggle_monitor(self, name: str, is_monitor: bool) -> None:
        try:
            if is_monitor:
                result = self.service.disable_monitor(name)
                verb = "desactivado"
            else:
                result = self.service.enable_monitor(name)
                verb = "activado"
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._write_log, f"[red]Error cambiando modo: {exc}[/red]")
            return
        color = "green" if result.success else "red"
        self.call_from_thread(
            self._write_log,
            f"[{color}]Modo monitor {verb} en {result.interface} "
            f"(método {result.method}).[/{color}] {result.message}",
        )
        self.call_from_thread(self.action_refresh)

    @work(thread=True, group="scan")
    def _worker_scan(self, name: str) -> None:
        try:
            networks = self.service.scan(name, duration_s=20.0)
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._write_log, f"[red]Error en escaneo: {exc}[/red]")
            return
        self.call_from_thread(
            self._write_log, f"[green]Escaneo completo: {len(networks)} redes.[/green]"
        )
        for net in networks[:30]:
            self.call_from_thread(
                self._write_log,
                f"  [b]{net.ssid or '<oculto>'}[/b] {net.bssid} "
                f"ch{net.channel} {net.encryption} ({net.signal_dbm} dBm)",
            )

    @work(thread=True, group="tools")
    def _worker_tool_status(self) -> None:
        try:
            status = self.service.tool_status()
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(
                self._write_log, f"[red]Error consultando herramientas: {exc}[/red]"
            )
            return
        installed = sum(1 for _, ok in status if ok)
        self.call_from_thread(
            self._write_log, f"[b]Herramientas: {installed}/{len(status)} instaladas[/b]"
        )
        for tool, ok in status:
            mark = "[green]✓[/green]" if ok else "[red]✗[/red]"
            self.call_from_thread(
                self._write_log, f"  {mark} {tool.name} [dim]({tool.category})[/dim]"
            )

    @work(thread=True, group="inject")
    def _worker_inject_test(self, name: str) -> None:
        try:
            result = self.service.test_injection(name)
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._write_log, f"[red]Error en test de inyección: {exc}[/red]")
            return
        self.session_injection = result
        color = "green" if result.working else "red"
        estado = "FUNCIONA" if result.working else "NO funciona"
        self.call_from_thread(
            self._write_log,
            f"[{color}]Inyección en {result.interface}: {estado}[/{color}] "
            f"(APs={result.responsive_aps}, {result.best_percentage}%)",
        )

    @work(thread=True, group="report")
    def _worker_report(self) -> None:
        report = EngagementReport(
            authorized=is_acknowledged(),
            scope_defined=self.service.scope().defined,
            interfaces=self._rows,
            networks=self.session_networks,
            credentials=self.session_credentials,
            captures=self.session_captures,
            injection=self.session_injection,
        )
        try:
            paths = self.service.write_report(report)
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._write_log, f"[red]Error al escribir reporte: {exc}[/red]")
            return
        for path in paths:
            self.call_from_thread(self._write_log, f"[green]Reporte:[/green] {path}")

    # ------------------------------------------------------------------ #
    #  Render
    # ------------------------------------------------------------------ #
    def _render_interfaces(self, ranked: list[ScoredInterface]) -> None:
        table = self.query_one("#iface_table", DataTable)
        table.clear()
        self._rows = [s.interface for s in ranked]
        for scored in ranked:
            iface = scored.interface
            bands = ", ".join(b.value for b in iface.bands) or "—"
            monitor = "[green]sí[/green]" if iface.supports_monitor else "[red]no[/red]"
            inj_colors = {"sí": "green", "no": "red", "probable": "yellow", "?": "dim"}
            inj = iface.injection_label
            injection = f"[{inj_colors[inj]}]{inj}[/{inj_colors[inj]}]"
            table.add_row(
                iface.name,
                iface.chipset or iface.driver or "—",
                iface.mode.value,
                monitor,
                injection,
                bands,
                str(scored.score),
            )
        if not ranked:
            self._write_log("[yellow]No se detectaron interfaces WiFi.[/yellow]")
        else:
            best = ranked[0].interface
            self._write_log(
                f"[green]{len(ranked)} interfaz(es).[/green] "
                f"Recomendada: [b]{best.name}[/b] ({', '.join(ranked[0].reasons)})."
            )


def run() -> None:
    """Punto de entrada de la TUI."""
    WironApp().run()
