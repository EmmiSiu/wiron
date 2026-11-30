"""Pantalla de ataque de la TUI: selección de objetivo dentro del alcance.

Muestra las redes detectadas marcando cuáles están dentro del ``scope``
autorizado y permite lanzar, SOLO contra objetivos autorizados, un ataque PMKID
(captura → 22000 → crack) o un deauth controlado. Las salvaguardas de
autorización se aplican en la capa de servicios/módulos; aquí además se señaliza
visualmente y se bloquea la acción con un mensaje claro.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from textual import work
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, RichLog, Static

from wiron.authorization import EngagementScope
from wiron.core.exceptions import WironError
from wiron.core.models import Network
from wiron.disclaimer import SHORT_BANNER
from wiron.services import WironService

if TYPE_CHECKING:
    from wiron.tui.app import WironApp


def tag_networks_scope(
    scope: EngagementScope, networks: list[Network]
) -> list[tuple[Network, bool]]:
    """Etiqueta cada red con si está dentro del alcance autorizado (puro)."""
    return [(n, scope.allows(bssid=n.bssid, ssid=n.ssid)) for n in networks]


class AttackScreen(Screen):
    """Pantalla de selección de objetivo y lanzamiento de ataques autorizados."""

    BINDINGS = [
        ("s", "scan", "Escanear"),
        ("p", "pmkid", "Ataque PMKID"),
        ("d", "deauth", "Deauth"),
        ("escape", "close", "Volver"),
    ]

    CSS = """
    #atk_banner { dock: top; height: 1; background: red; color: white; text-align: center; }
    #atk_table { height: 1fr; border: round $warning; }
    #atk_log { height: 12; border: round $primary; }
    """

    def __init__(self, service: WironService, interface: str, scope: EngagementScope) -> None:
        super().__init__()
        self.service = service
        self.interface = interface
        self.scope = scope
        self._targets: list[Network] = []

    def compose(self) -> ComposeResult:
        yield Static(f"OBJETIVOS · {self.interface} · {SHORT_BANNER}", id="atk_banner")
        with Vertical():
            yield Static("[b]Redes detectadas[/b] (✓ = dentro del alcance autorizado)")
            yield DataTable(id="atk_table", cursor_type="row")
            yield RichLog(id="atk_log", markup=True, wrap=True)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#atk_table", DataTable)
        table.add_columns("SSID", "BSSID", "Canal", "Cifrado", "Señal", "Alcance")
        self._log("Pulsa [b]s[/b] para escanear. Solo podrás atacar objetivos en el alcance.")
        if not self.scope.defined:
            self._log(
                "[yellow]No hay scope.yml definido: los ataques exigen "
                "WIRON_I_HAVE_AUTHORIZATION=yes y tu responsabilidad.[/yellow]"
            )

    # ------------------------------------------------------------------ #
    #  Utilidades
    # ------------------------------------------------------------------ #
    def _log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.query_one("#atk_log", RichLog).write(f"[dim]{ts}[/dim] {message}")

    def _selected(self) -> Network | None:
        table = self.query_one("#atk_table", DataTable)
        row = table.cursor_row
        if self._targets and row is not None and 0 <= row < len(self._targets):
            return self._targets[row]
        return None

    def _wironapp(self) -> WironApp:
        return self.app  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    #  Acciones
    # ------------------------------------------------------------------ #
    def action_close(self) -> None:
        self.app.pop_screen()

    def action_scan(self) -> None:
        self._log(f"Escaneando en {self.interface}…")
        self._worker_scan()

    def action_pmkid(self) -> None:
        target = self._selected()
        if target is None:
            self._log("[red]Selecciona un objetivo primero.[/red]")
            return
        if self.scope.defined and not self.scope.allows(bssid=target.bssid, ssid=target.ssid):
            self._log(f"[red]{target.bssid} está FUERA del alcance autorizado.[/red]")
            return
        wordlists = self.service.list_wordlists()
        if not wordlists:
            self._log("[red]No hay wordlists. Añade una en wordlists/.[/red]")
            return
        self._log(f"Lanzando ataque PMKID sobre {target.ssid or target.bssid}…")
        self._worker_pmkid(str(wordlists[0]), target.channel)

    def action_deauth(self) -> None:
        target = self._selected()
        if target is None:
            self._log("[red]Selecciona un objetivo primero.[/red]")
            return
        self._log(f"Enviando deauth a {target.bssid}…")
        self._worker_deauth(target.bssid)

    # ------------------------------------------------------------------ #
    #  Workers
    # ------------------------------------------------------------------ #
    @work(thread=True, group="atk_scan")
    def _worker_scan(self) -> None:
        try:
            networks = self.service.scan(self.interface, duration_s=15.0)
        except Exception as exc:  # noqa: BLE001
            self.app.call_from_thread(self._log, f"[red]Error en escaneo: {exc}[/red]")
            return
        self.app.call_from_thread(self._render_networks, networks)

    @work(thread=True, group="atk_pmkid")
    def _worker_pmkid(self, wordlist: str, channel: int | None) -> None:
        try:
            result = self.service.pmkid_attack(
                self.interface, wordlist, duration_s=30.0, channel=channel
            )
        except WironError as exc:
            self.app.call_from_thread(self._log, f"[red]Bloqueado/err: {exc}[/red]")
            return
        except Exception as exc:  # noqa: BLE001
            self.app.call_from_thread(self._log, f"[red]Error: {exc}[/red]")
            return
        self.app.call_from_thread(self._log, f"[green]{result.message}[/green]")
        app = self._wironapp()
        if result.pcapng:
            self.app.call_from_thread(app.record_capture, str(result.pcapng))
        for cred in result.credentials:
            self.app.call_from_thread(app.record_credential, cred)
            self.app.call_from_thread(
                self._log, f"  [b][CLAVE][/b] {cred.ssid or '?'} -> {cred.password}"
            )

    @work(thread=True, group="atk_deauth")
    def _worker_deauth(self, bssid: str) -> None:
        try:
            self.service.deauth(self.interface, bssid, count=5)
        except WironError as exc:
            self.app.call_from_thread(self._log, f"[red]Deauth bloqueado: {exc}[/red]")
            return
        except Exception as exc:  # noqa: BLE001
            self.app.call_from_thread(self._log, f"[red]Error en deauth: {exc}[/red]")
            return
        self.app.call_from_thread(self._log, f"[green]Deauth enviado a {bssid}.[/green]")

    # ------------------------------------------------------------------ #
    #  Render
    # ------------------------------------------------------------------ #
    def _render_networks(self, networks: list[Network]) -> None:
        table = self.query_one("#atk_table", DataTable)
        table.clear()
        tagged = tag_networks_scope(self.scope, networks)
        self._targets = [n for n, _ in tagged]
        self._wironapp().session_networks = list(networks)
        for net, in_scope in tagged:
            mark = "[green]✓[/green]" if in_scope else "[red]✗[/red]"
            table.add_row(
                net.ssid or "<oculto>",
                net.bssid,
                str(net.channel),
                net.encryption,
                str(net.signal_dbm),
                mark,
            )
        self._log(f"[green]{len(networks)} redes.[/green] Selecciona y pulsa [b]p[/b] o [b]d[/b].")
