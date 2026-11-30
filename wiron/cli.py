"""Interfaz de línea de comandos de WIRON.

Sin subcomando lanza la TUI Textual. Con subcomando ofrece operaciones no
interactivas (útiles para scripting, CI y entornos sin TTY). El disclaimer legal
se muestra en todo arranque.
"""

from __future__ import annotations

import argparse
import logging
import sys

from wiron import __version__
from wiron.authorization import is_acknowledged, load_scope
from wiron.config import load_config
from wiron.core.exceptions import WironError
from wiron.core.preflight import Severity
from wiron.core.shell import SubprocessRunner
from wiron.disclaimer import SHORT_BANNER, render_disclaimer
from wiron.logging_setup import setup_logging
from wiron.modules.hashcat import CrackResult
from wiron.reporting import EngagementReport
from wiron.services import WironService

logger = logging.getLogger("wiron")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wiron",
        description="WIRON — framework de auditoría WiFi para pruebas AUTORIZADAS.",
        epilog=SHORT_BANNER,
    )
    parser.add_argument("--version", action="version", version=f"WIRON {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Logging en modo DEBUG.")
    parser.add_argument(
        "--no-banner", action="store_true", help="No mostrar el disclaimer al arrancar."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Previsualizar los comandos sin ejecutarlos (útil para monitor/deauth/capture).",
    )

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", help="Lanzar la interfaz TUI (por defecto).")
    sub.add_parser("doctor", help="Chequeos de preflight (root, iw, rfkill, herramientas…).")
    sub.add_parser("interfaces", help="Listar interfaces WiFi detectadas.")
    sub.add_parser("tools", help="Mostrar herramientas integradas y su disponibilidad.")

    p_mon = sub.add_parser("monitor", help="Gestionar el modo monitor.")
    p_mon.add_argument("action", choices=["start", "stop"])
    p_mon.add_argument("interface")
    p_mon.add_argument(
        "--method", choices=["iw", "airmon-ng"], default="iw", help="Método (por defecto: iw)."
    )
    p_mon.add_argument(
        "--kill", action="store_true", help="Detener procesos interferentes (NetworkManager…)."
    )

    p_mac = sub.add_parser("macchanger", help="Cambiar o mostrar la MAC de una interfaz.")
    p_mac.add_argument("interface")
    g_mac = p_mac.add_mutually_exclusive_group()
    g_mac.add_argument("--random", action="store_true", help="MAC aleatoria (por defecto).")
    g_mac.add_argument("--mac", help="Fijar una MAC concreta (aa:bb:cc:dd:ee:ff).")
    g_mac.add_argument("--permanent", action="store_true", help="Restaurar la MAC de fábrica.")
    g_mac.add_argument("--show", action="store_true", help="Solo mostrar la MAC actual.")

    p_scan = sub.add_parser("scan", help="Escanear redes (requiere interfaz en modo monitor).")
    p_scan.add_argument("interface")
    p_scan.add_argument("--duration", type=float, default=20.0, help="Duración en segundos.")
    p_scan.add_argument("--channel", type=int, default=None, help="Fijar un canal.")
    p_scan.add_argument("--report", action="store_true", help="Escribir reporte Markdown/JSON.")

    p_inj = sub.add_parser(
        "inject-test", help="Probar inyección con aireplay-ng --test (interfaz en monitor)."
    )
    p_inj.add_argument("interface")

    p_wscan = sub.add_parser("wps-scan", help="Descubrir APs con WPS habilitado (wash).")
    p_wscan.add_argument("interface")
    p_wscan.add_argument("--channel", type=int, default=None, help="Fijar un canal.")
    p_wscan.add_argument("--duration", type=float, default=20.0, help="Duración de escucha (s).")

    p_wps = sub.add_parser(
        "wps", help="Ataque WPS (Pixie Dust/PIN) a un BSSID autorizado (requiere autorización)."
    )
    p_wps.add_argument("interface")
    p_wps.add_argument("bssid")
    p_wps.add_argument("--channel", type=int, default=None, help="Canal del AP objetivo.")
    p_wps.add_argument("--pin", default=None, help="Probar un PIN concreto (4–8 dígitos).")
    p_wps.add_argument(
        "--no-pixie", action="store_true", help="Desactivar Pixie Dust (fuerza bruta de PIN)."
    )
    p_wps.add_argument("--timeout", type=float, default=180.0, help="Timeout del ataque (s).")
    p_wps.add_argument("--report", action="store_true", help="Escribir reporte Markdown/JSON.")

    sub.add_parser("wordlists", help="Listar wordlists disponibles.")
    sub.add_parser("profiles", help="Listar perfiles de ataque disponibles.")
    sub.add_parser("caplets", help="Listar caplets de bettercap con nombre.")

    p_bc = sub.add_parser("bettercap", help="Lanzar bettercap (reconocimiento/MITM).")
    p_bc.add_argument("interface")
    p_bc.add_argument(
        "--caplet",
        default=None,
        help="Caplet con nombre (ver 'wiron caplets') o ruta a un archivo .cap.",
    )

    p_ki = sub.add_parser("kismet", help="Lanzar kismet (sniffer 802.11 pasivo).")
    p_ki.add_argument("interface")

    p_cap = sub.add_parser("capture", help="Capturar PMKID/handshake con hcxdumptool.")
    p_cap.add_argument("interface")
    p_cap.add_argument("--duration", type=float, default=60.0, help="Duración en segundos.")
    p_cap.add_argument("--channel", type=int, default=None, help="Fijar un canal.")

    p_conv = sub.add_parser("convert", help="Convertir captura .pcapng a formato 22000.")
    p_conv.add_argument("pcapng")

    p_sum = sub.add_parser(
        "report-summary",
        help="Agregar los reportes del engagement en un resumen consolidado.",
    )
    p_sum.add_argument(
        "--no-write", action="store_true", help="Solo mostrar el resumen, sin escribir archivos."
    )

    p_crack = sub.add_parser("crack", help="Crackear un hash 22000 con hashcat.")
    p_crack.add_argument("hashfile")
    p_crack.add_argument("wordlist")

    p_pmkid = sub.add_parser(
        "pmkid", help="Pipeline completo: captura PMKID → 22000 → crack (requiere autorización)."
    )
    p_pmkid.add_argument("interface")
    p_pmkid.add_argument("wordlist")
    p_pmkid.add_argument("--duration", type=float, default=60.0, help="Duración de captura (s).")
    p_pmkid.add_argument("--channel", type=int, default=None, help="Fijar un canal.")
    p_pmkid.add_argument("--report", action="store_true", help="Escribir reporte Markdown/JSON.")

    p_qs = sub.add_parser(
        "quickstart",
        help="Flujo guiado 0→handshake (doctor→monitor→inyección→pmkid→reporte).",
    )
    p_qs.add_argument(
        "interface", nargs="?", default=None, help="Interfaz (auto-selecciona la mejor si falta)."
    )
    p_qs.add_argument("--profile", default=None, help="Perfil de ataque (ver 'wiron profiles').")
    p_qs.add_argument("--wordlist", default="rockyou.txt", help="Wordlist para el crack.")
    p_qs.add_argument("--duration", type=float, default=60.0, help="Duración de captura (s).")
    p_qs.add_argument("--channel", type=int, default=None, help="Fijar un canal.")
    p_qs.add_argument(
        "--no-attack", action="store_true", help="Parar tras la prueba de inyección."
    )

    return parser


# --------------------------------------------------------------------------- #
#  Renderizado (Rich si está disponible; texto plano como fallback)
# --------------------------------------------------------------------------- #
def _print_interfaces(service: WironService) -> int:
    ranked = service.rank_interfaces()
    try:
        from rich.console import Console
        from rich.table import Table

        table = Table(title="Interfaces WiFi detectadas")
        for col in (
            "Interfaz", "Chipset/Driver", "Modo", "Monitor", "Inyección", "Bandas", "USB", "Score"
        ):
            table.add_column(col)
        for scored in ranked:
            i = scored.interface
            table.add_row(
                i.name,
                i.chipset or i.driver or "—",
                i.mode.value,
                "sí" if i.supports_monitor else "no",
                i.injection_label,
                ", ".join(b.value for b in i.bands) or "—",
                "sí" if i.is_usb else "no",
                str(scored.score),
            )
        Console().print(table)
    except Exception:  # noqa: BLE001 - fallback sin rich
        for scored in ranked:
            i = scored.interface
            print(f"{i.name:12} {i.mode.value:8} monitor={i.supports_monitor} score={scored.score}")
    if not ranked:
        print("No se detectaron interfaces WiFi.")
    return 0


def _print_tools(service: WironService) -> int:
    status = service.tool_status()
    installed = sum(1 for _, ok in status if ok)
    try:
        from rich.console import Console
        from rich.table import Table

        table = Table(title=f"Herramientas integradas ({installed}/{len(status)} instaladas)")
        for col in ("Herramienta", "Categoría", "Instalada", "Paquete apt"):
            table.add_column(col)
        for tool, ok in status:
            table.add_row(tool.name, tool.category, "✓" if ok else "✗", tool.apt_package)
        Console().print(table)
    except Exception:  # noqa: BLE001
        for tool, ok in status:
            print(f"[{'x' if ok else ' '}] {tool.name} ({tool.category})")
    return 0


def _print_doctor(service: WironService) -> int:
    results = service.doctor()
    icon = {
        Severity.OK: "[green]OK[/green]",
        Severity.INFO: "[cyan]i[/cyan]",
        Severity.WARN: "[yellow]![/yellow]",
        Severity.ERROR: "[red]X[/red]",
    }
    try:
        from rich.console import Console
        from rich.table import Table

        table = Table(title="WIRON · preflight (doctor)")
        for col in ("Estado", "Chequeo", "Detalle"):
            table.add_column(col)
        for r in results:
            table.add_row(icon[r.severity], r.name, r.detail)
        Console().print(table)
    except Exception:  # noqa: BLE001
        for r in results:
            print(f"[{r.severity.value:5}] {r.name}: {r.detail}")
    has_error = any(r.severity is Severity.ERROR for r in results)
    return 1 if has_error else 0


def _run_macchanger(service: WironService, args: argparse.Namespace) -> int:
    if args.show:
        info = service.show_mac(args.interface)
        if not info:
            print("No se pudo leer la MAC.")
            return 1
        for key, value in info.items():
            print(f"  {key}: {value}")
        return 0
    mode = "set" if args.mac else "permanent" if args.permanent else "random"
    new_mac = service.change_mac(args.interface, mode=mode, mac=args.mac)
    print(f"Nueva MAC de {args.interface}: {new_mac}")
    return 0 if new_mac else 1


def _run_monitor(service: WironService, args: argparse.Namespace) -> int:
    if args.action == "start":
        result = service.enable_monitor(
            args.interface, method=args.method, kill_interfering=args.kill
        )
    else:
        result = service.disable_monitor(args.interface, method=args.method)
    status = "OK" if result.success else "FALLO"
    print(f"[{status}] {result.interface}: {result.previous_mode.value} → {result.new_mode.value} "
          f"(método {result.method}). {result.message}")
    return 0 if result.success else 1


def _write_report(service: WironService, **fields) -> None:
    scope = load_scope(service.config.scope_file)
    report = EngagementReport(
        authorized=is_acknowledged(), scope_defined=scope.defined, **fields
    )
    for path in service.write_report(report):
        print(f"  reporte: {path}")


def _run_scan(service: WironService, args: argparse.Namespace) -> int:
    networks = service.scan(args.interface, duration_s=args.duration, channel=args.channel)
    print(f"Redes detectadas: {len(networks)}")
    for net in networks:
        print(f"  {net.ssid or '<oculto>':24} {net.bssid}  ch{net.channel}  "
              f"{net.encryption}  {net.signal_dbm} dBm  clientes={len(net.clients)}")
    if args.report:
        _write_report(service, networks=networks)
    return 0


def _run_inject_test(service: WironService, args: argparse.Namespace) -> int:
    result = service.test_injection(args.interface)
    estado = "FUNCIONA" if result.working else "NO funciona"
    print(f"Inyección en {result.interface}: {estado}")
    if result.responsive_aps is not None:
        print(f"  AP que responden: {result.responsive_aps}")
    if result.best_percentage is not None:
        print(f"  Mejor porcentaje: {result.best_percentage}%")
    return 0 if result.working else 1


def _run_wps_scan(service: WironService, args: argparse.Namespace) -> int:
    nets = service.wps_scan(args.interface, duration_s=args.duration, channel=args.channel)
    print(f"APs con WPS detectados: {len(nets)}")
    for n in nets:
        lock = "bloqueado" if n.locked else "abierto"
        rssi = "—" if n.rssi is None else f"{n.rssi} dBm"
        chan = "?" if n.channel is None else n.channel
        print(
            f"  {n.ssid or '<oculto>':24} {n.bssid}  ch{chan}  "
            f"WPS {n.wps_version or '?'}  {lock}  {rssi}"
        )
    return 0


def _run_wps(service: WironService, args: argparse.Namespace) -> int:
    result = service.wps_attack(
        args.interface,
        args.bssid,
        channel=args.channel,
        pixie_dust=not args.no_pixie,
        pin=args.pin,
        timeout=args.timeout,
    )
    if result.success:
        print(f"WPS: objetivo {result.bssid}")
        if result.ssid:
            print(f"  SSID: {result.ssid}")
        if result.pin:
            print(f"  PIN WPS: {result.pin}")
        if result.psk:
            print(f"  PSK (WPA): {result.psk}")
    else:
        print(f"WPS: sin resultado contra {result.bssid} (prueba otro chipset o un PIN).")

    if args.report:
        # Una PSK recuperada por WPS es una credencial del engagement.
        creds = (
            [CrackResult(password=result.psk, bssid=result.bssid, ssid=result.ssid or "")]
            if result.psk
            else []
        )
        _write_report(
            service,
            interfaces=service.list_interfaces(),
            wps=[result],
            credentials=creds,
        )
    return 0 if result.success else 1


def _print_wordlists(service: WironService) -> int:
    wls = service.list_wordlists()
    print(f"Wordlists disponibles: {len(wls)}")
    for wl in wls:
        print(f"  {wl}")
    return 0


def _print_profiles(service: WironService) -> int:
    profiles = service.profiles()
    print(f"Perfiles disponibles: {len(profiles)}")
    for name, p in profiles.items():
        attack = "sí" if p.do_attack else "no"
        print(f"  {name:16} {p.description}")
        print(f"    (duración={p.duration_s:.0f}s, wordlist={p.wordlist}, ataca={attack})")
    return 0


def _print_caplets(service: WironService) -> int:
    caplets = service.caplets()
    print(f"Caplets de bettercap disponibles: {len(caplets)}")
    for name, c in caplets.items():
        print(f"  {name:16} {c.description}")
        print(f"    $ bettercap -eval \"{c.eval_string()}\"")
    return 0


def _launch_interactive(argv: list[str], *, dry_run: bool) -> int:
    if dry_run:
        print("[dry-run] " + " ".join(argv))
        return 0
    import subprocess  # noqa: S404

    print("Lanzando (interactivo): " + " ".join(argv))
    return subprocess.run(argv).returncode  # noqa: S603


def _run_bettercap(service: WironService, args: argparse.Namespace) -> int:
    argv = service.bettercap_command(args.interface, caplet=args.caplet)
    return _launch_interactive(argv, dry_run=args.dry_run)


def _run_kismet(service: WironService, args: argparse.Namespace) -> int:
    argv = service.kismet_command(args.interface)
    return _launch_interactive(argv, dry_run=args.dry_run)


def _run_capture(service: WironService, args: argparse.Namespace) -> int:
    pcapng = service.capture_pmkid(
        args.interface, duration_s=args.duration, channel=args.channel
    )
    if pcapng is None:
        print("No se obtuvo captura utilizable.")
        return 1
    print(f"Captura: {pcapng}")
    return 0


def _run_convert(service: WironService, args: argparse.Namespace) -> int:
    from pathlib import Path

    hashfile = service.convert_capture(Path(args.pcapng))
    if hashfile is None:
        print("La captura no produjo hashes 22000.")
        return 1
    print(f"Hashes 22000: {hashfile}")
    return 0


def _run_report_summary(service: WironService, args: argparse.Namespace) -> int:
    if args.no_write:
        summary = service.aggregate_engagement()
        paths: list = []
    else:
        summary, paths = service.write_engagement_summary()
    if summary.runs == 0:
        print("No hay reportes que agregar (ejecuta una auditoría con --report primero).")
        return 1
    print(f"Engagement: {summary.runs} corrida(s) agregadas.")
    print(f"  Redes únicas: {len(summary.networks)}")
    print(f"  Credenciales recuperadas: {len(summary.credentials)}")
    print(f"  Capturas: {len(summary.captures)}")
    for path in paths:
        print(f"  Escrito: {path}")
    return 0


def _print_credentials(creds: list) -> None:
    for cred in creds:
        print(f"  [CLAVE] {cred.ssid or '<ssid?>'} ({cred.bssid or '?'}) -> {cred.password}")


def _run_crack(service: WironService, args: argparse.Namespace) -> int:
    creds = service.crack_22000(args.hashfile, args.wordlist)
    print(f"Credenciales recuperadas: {len(creds)}")
    _print_credentials(creds)
    return 0 if creds else 1


def _run_quickstart(service: WironService, args: argparse.Namespace) -> int:
    from wiron.quickstart import run_quickstart

    symbol = {"ok": "✓", "warn": "!", "error": "✗", "skip": "–"}

    # Parámetros base (CLI) y, si se indica, aplica el perfil encima.
    wordlist, duration, channel, do_attack = (
        args.wordlist, args.duration, args.channel, not args.no_attack
    )
    if args.profile:
        try:
            profile = service.profiles()[args.profile]
        except KeyError:
            print(f"Perfil desconocido: {args.profile}. Usa 'wiron profiles'.")
            return 2
        wordlist, duration, channel, do_attack = (
            profile.wordlist, profile.duration_s, profile.channel, profile.do_attack
        )
        print(f"Perfil: {profile.name} — {profile.description}")

    def emit(name: str, status: str, detail: str) -> None:
        print(f"  [{symbol.get(status, '?')}] {name:10} {detail}")

    print("== WIRON quickstart ==")
    outcome = run_quickstart(
        service,
        interface=args.interface,
        wordlist=wordlist,
        duration_s=duration,
        channel=channel,
        do_attack=do_attack,
        emit=emit,
    )
    if outcome.credentials:
        _print_credentials(outcome.credentials)
    if outcome.aborted:
        print("Flujo abortado: revisa el paso en error.")
        return 1
    return 0


def _run_pmkid(service: WironService, args: argparse.Namespace) -> int:
    result = service.pmkid_attack(
        args.interface, args.wordlist, duration_s=args.duration, channel=args.channel
    )
    print(result.message)
    if result.pcapng:
        print(f"  captura:  {result.pcapng}")
    if result.hashfile:
        print(f"  hashes:   {result.hashfile}")
    _print_credentials(result.credentials)
    if args.report:
        captures = [str(result.pcapng)] if result.pcapng else []
        _write_report(service, credentials=result.credentials, captures=captures)
    return 0 if result.credentials else 1


# --------------------------------------------------------------------------- #
#  Entry point
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    config = load_config()
    setup_logging(level=logging.DEBUG if args.verbose else logging.INFO, log_dir=config.logs_dir)

    if not args.no_banner:
        print(render_disclaimer(), file=sys.stderr)

    command = args.command or "tui"

    try:
        if command == "tui":
            from wiron.tui import run

            run()
            return 0

        runner = SubprocessRunner(dry_run=True) if args.dry_run else None
        if args.dry_run:
            print("[dry-run] Los comandos se mostrarán sin ejecutarse.", file=sys.stderr)
        service = WironService(runner=runner, config=config)
        if command == "doctor":
            return _print_doctor(service)
        if command == "interfaces":
            return _print_interfaces(service)
        if command == "tools":
            return _print_tools(service)
        if command == "monitor":
            return _run_monitor(service, args)
        if command == "macchanger":
            return _run_macchanger(service, args)
        if command == "scan":
            return _run_scan(service, args)
        if command == "inject-test":
            return _run_inject_test(service, args)
        if command == "wps-scan":
            return _run_wps_scan(service, args)
        if command == "wps":
            return _run_wps(service, args)
        if command == "wordlists":
            return _print_wordlists(service)
        if command == "profiles":
            return _print_profiles(service)
        if command == "caplets":
            return _print_caplets(service)
        if command == "bettercap":
            return _run_bettercap(service, args)
        if command == "kismet":
            return _run_kismet(service, args)
        if command == "capture":
            return _run_capture(service, args)
        if command == "convert":
            return _run_convert(service, args)
        if command == "report-summary":
            return _run_report_summary(service, args)
        if command == "crack":
            return _run_crack(service, args)
        if command == "pmkid":
            return _run_pmkid(service, args)
        if command == "quickstart":
            return _run_quickstart(service, args)
    except WironError as exc:
        logger.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return 130

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
