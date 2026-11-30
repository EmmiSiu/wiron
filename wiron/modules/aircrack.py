"""Wrapper de la suite aircrack-ng (airodump-ng, aireplay-ng, aircrack-ng).

El parseo de resultados (CSV de airodump, salida de aircrack) se implementa como
funciones puras y testeables, separadas de la orquestación de procesos.
"""

from __future__ import annotations

import csv
import io
import logging
import re
import time
from pathlib import Path

from wiron.authorization import EngagementScope, ensure_target_authorized
from wiron.core.exceptions import CommandError
from wiron.core.models import Network
from wiron.core.validators import validate_bssid, validate_channel, validate_interface
from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

_KEY_FOUND_RE = re.compile(r"KEY FOUND!\s*\[\s*(?P<key>.+?)\s*\]")
_STATION_HEADER = "Station MAC"


def parse_airodump_csv(text: str) -> list[Network]:
    """Parsea un CSV de airodump-ng (``*-01.csv``) en una lista de redes.

    El fichero tiene dos secciones: APs y estaciones (clientes). Las estaciones
    se asocian como clientes de su BSSID cuando es posible.
    """
    # Separar las dos secciones por el encabezado de estaciones.
    lines = text.splitlines()
    split_idx = next(
        (i for i, ln in enumerate(lines) if ln.strip().startswith(_STATION_HEADER)),
        len(lines),
    )
    ap_block = "\n".join(lines[:split_idx])
    station_block = "\n".join(lines[split_idx:])

    networks: dict[str, Network] = {}

    for row in csv.reader(io.StringIO(ap_block)):
        if len(row) < 14 or not row[0].strip() or row[0].strip() == "BSSID":
            continue
        try:
            bssid = validate_bssid(row[0].strip())
        except ValueError:
            continue
        networks[bssid] = Network(
            bssid=bssid,
            ssid=row[13].strip(),
            channel=_safe_int(row[3]),
            encryption=row[5].strip(),
            cipher=row[6].strip(),
            authentication=row[7].strip(),
            signal_dbm=_safe_int(row[8]),
        )

    # Asociar clientes a sus APs.
    for row in csv.reader(io.StringIO(station_block)):
        if len(row) < 6 or row[0].strip() in {"", _STATION_HEADER}:
            continue
        station = row[0].strip().lower()
        ap_bssid = row[5].strip().lower()
        net = networks.get(ap_bssid)
        if net is not None and station not in net.clients:
            net.clients.append(station)

    return list(networks.values())


def parse_aircrack_output(text: str) -> str | None:
    """Extrae la clave encontrada de la salida de aircrack-ng, o ``None``."""
    match = _KEY_FOUND_RE.search(text)
    return match.group("key") if match else None


def _safe_int(value: str) -> int | None:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return None


class AircrackSuite(ToolWrapper):
    """Orquesta las herramientas de la suite aircrack-ng."""

    binary = "airodump-ng"
    apt_package = "aircrack-ng"
    version_flag = "--help"

    # ------------------------------------------------------------------ #
    #  Construcción de invocaciones (puro, testeable)
    # ------------------------------------------------------------------ #
    @staticmethod
    def build_scan_argv(
        interface: str,
        write_prefix: str,
        *,
        channel: int | None = None,
        bssid: str | None = None,
    ) -> list[str]:
        argv = [
            "airodump-ng",
            validate_interface(interface),
            "--write",
            write_prefix,
            "--output-format",
            "csv",
        ]
        if channel is not None:
            argv += ["--channel", str(validate_channel(channel))]
        if bssid is not None:
            argv += ["--bssid", validate_bssid(bssid)]
        return argv

    @staticmethod
    def build_deauth_argv(
        interface: str,
        bssid: str,
        *,
        count: int = 5,
        client: str | None = None,
    ) -> list[str]:
        argv = [
            "aireplay-ng",
            "--deauth",
            str(int(count)),
            "-a",
            validate_bssid(bssid),
        ]
        if client is not None:
            argv += ["-c", validate_bssid(client)]
        argv.append(validate_interface(interface))
        return argv

    @staticmethod
    def build_crack_argv(
        capture: str,
        wordlist: str,
        *,
        bssid: str | None = None,
    ) -> list[str]:
        argv = ["aircrack-ng", "-w", wordlist]
        if bssid is not None:
            argv += ["-b", validate_bssid(bssid)]
        argv.append(capture)
        return argv

    # ------------------------------------------------------------------ #
    #  Orquestación (integración; se prueba con smoke test, no unit)
    # ------------------------------------------------------------------ #
    def scan(
        self,
        interface: str,
        *,
        duration_s: float = 20.0,
        channel: int | None = None,
        captures_dir: Path | None = None,
    ) -> list[Network]:
        """Escanea redes durante ``duration_s`` segundos y devuelve lo observado.

        airodump-ng se ejecuta de forma acotada por tiempo; al expirar el
        *timeout* el proceso termina y se parsea el CSV que deja en disco.
        """
        self.require()
        out_dir = captures_dir or Path.cwd() / "captures"
        out_dir.mkdir(parents=True, exist_ok=True)
        prefix = str(out_dir / f"scan_{int(time.time())}")
        argv = self.build_scan_argv(interface, prefix, channel=channel)

        try:
            self._runner.run(argv, timeout=duration_s)
        except CommandError as exc:
            # El timeout es el fin normal de un escaneo acotado por tiempo.
            logger.debug("airodump-ng finalizó (esperado por timeout): %s", exc)

        csv_path = Path(f"{prefix}-01.csv")
        if not csv_path.is_file():
            logger.warning("airodump-ng no generó CSV en %s", csv_path)
            return []
        return parse_airodump_csv(csv_path.read_text(encoding="utf-8", errors="replace"))

    def deauth(
        self,
        interface: str,
        bssid: str,
        *,
        scope: EngagementScope,
        count: int = 5,
        client: str | None = None,
    ) -> None:
        """Envía deauth controlado. **Requiere autorización y objetivo en scope.**

        Pensado únicamente para forzar un handshake en una red PROPIA/AUTORIZADA
        durante una auditoría. Se bloquea si el objetivo no está en el alcance.
        """
        ensure_target_authorized(scope, bssid=bssid)
        self.require_binary("aireplay-ng", "aircrack-ng")
        argv = self.build_deauth_argv(interface, bssid, count=count, client=client)
        logger.warning("Enviando deauth AUTORIZADO a %s (count=%d)", bssid, count)
        self._runner.run(argv, timeout=30, check=True)

    def crack(
        self,
        capture: str,
        wordlist: str,
        *,
        bssid: str | None = None,
        timeout: float = 3600.0,
    ) -> str | None:
        """Ejecuta cracking offline y devuelve la clave si se encontró."""
        self.require_binary("aircrack-ng", "aircrack-ng")
        argv = self.build_crack_argv(capture, wordlist, bssid=bssid)
        res = self._runner.run(argv, timeout=timeout)
        return parse_aircrack_output(res.stdout)
