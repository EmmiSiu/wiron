"""Agregación de reportes de un engagement.

Consolida los reportes individuales (``reporte_*.json`` que escribe
:mod:`wiron.reporting`) de un directorio en un único resumen del engagement:
redes únicas vistas a lo largo de todas las corridas, credenciales recuperadas
sin duplicar, capturas e interfaces, y el rango temporal cubierto.

El parseo es tolerante: lee los ``dict`` ya deserializados e ignora claves que
no conoce, de modo que funciona aunque el esquema del reporte crezca con el
tiempo. La agregación en sí es pura (``aggregate_reports`` recibe ``list[dict]``)
y por tanto trivialmente testeable sin tocar disco.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from wiron import __version__
from wiron.disclaimer import SHORT_BANNER

logger = logging.getLogger(__name__)

REPORT_GLOB = "reporte_*.json"
SUMMARY_PREFIX = "resumen_engagement"


@dataclass(slots=True)
class AggregatedNetwork:
    """Una red consolidada a partir de todas las corridas que la vieron."""

    bssid: str
    ssid: str = ""
    channel: int | None = None
    encryption: str = ""
    best_signal_dbm: int | None = None
    times_seen: int = 0


@dataclass(slots=True)
class AggregatedCredential:
    """Una credencial recuperada (única por BSSID+SSID+clave)."""

    bssid: str
    ssid: str
    password: str


@dataclass(slots=True)
class EngagementSummary:
    """Resumen consolidado de un engagement (varias corridas)."""

    runs: int = 0
    first_run: str | None = None
    last_run: str | None = None
    tool_version: str = __version__
    any_authorized: bool = False
    all_authorized: bool = True
    interfaces: list[str] = field(default_factory=list)
    networks: list[AggregatedNetwork] = field(default_factory=list)
    credentials: list[AggregatedCredential] = field(default_factory=list)
    captures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "summary": "Resumen de engagement WIRON",
            "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
            "tool_version": self.tool_version,
            "disclaimer": SHORT_BANNER,
            "runs": self.runs,
            "first_run": self.first_run,
            "last_run": self.last_run,
            "any_authorized": self.any_authorized,
            "all_authorized": self.all_authorized,
            "interfaces": list(self.interfaces),
            "networks": [
                {
                    "bssid": n.bssid,
                    "ssid": n.ssid,
                    "channel": n.channel,
                    "encryption": n.encryption,
                    "best_signal_dbm": n.best_signal_dbm,
                    "times_seen": n.times_seen,
                }
                for n in self.networks
            ],
            "credentials": [
                {"bssid": c.bssid, "ssid": c.ssid, "password": c.password}
                for c in self.credentials
            ],
            "captures": list(self.captures),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Resumen de engagement WIRON")
        lines.append("")
        lines.append(f"> {SHORT_BANNER}")
        lines.append("")
        lines.append(f"- **Corridas agregadas:** {self.runs}")
        if self.first_run or self.last_run:
            lines.append(f"- **Rango:** {self.first_run or '?'} → {self.last_run or '?'}")
        lines.append(
            f"- **Autorización:** "
            f"{'todas declaradas' if self.all_authorized else 'ALGUNA sin declarar'}"
        )
        lines.append(f"- **Redes únicas:** {len(self.networks)}")
        lines.append(f"- **Credenciales recuperadas:** {len(self.credentials)}")
        lines.append(f"- **Capturas:** {len(self.captures)}")
        lines.append("")

        lines.append("## Redes únicas")
        if self.networks:
            lines.append("| BSSID | SSID | Canal | Cifrado | Mejor señal | Vista en N corridas |")
            lines.append("|---|---|---|---|---|---|")
            for n in self.networks:
                sig = "—" if n.best_signal_dbm is None else str(n.best_signal_dbm)
                chan = "?" if n.channel is None else str(n.channel)
                cells = [
                    n.bssid, n.ssid or "<oculto>", chan,
                    n.encryption or "?", sig, str(n.times_seen),
                ]
                lines.append("| " + " | ".join(cells) + " |")
        else:
            lines.append("_Sin redes registradas._")
        lines.append("")

        lines.append("## Credenciales recuperadas")
        if self.credentials:
            lines.append("| SSID | BSSID | Clave |")
            lines.append("|---|---|---|")
            for c in self.credentials:
                lines.append(f"| {c.ssid or '?'} | {c.bssid or '?'} | {c.password} |")
        else:
            lines.append("_Ninguna._")
        lines.append("")

        if self.interfaces:
            lines.append("## Interfaces utilizadas")
            for name in self.interfaces:
                lines.append(f"- {name}")
            lines.append("")

        return "\n".join(lines)


def aggregate_reports(reports: list[dict]) -> EngagementSummary:
    """Consolida una lista de reportes (ya deserializados) en un resumen."""
    summary = EngagementSummary(runs=len(reports))
    if not reports:
        summary.all_authorized = False
        return summary

    stamps: list[str] = []
    nets: dict[str, AggregatedNetwork] = {}
    creds: dict[tuple[str, str, str], AggregatedCredential] = {}
    captures: list[str] = []
    interfaces: list[str] = []
    authorized_flags: list[bool] = []

    for rep in reports:
        if not isinstance(rep, dict):
            continue
        stamp = rep.get("generated_at")
        if isinstance(stamp, str) and stamp:
            stamps.append(stamp)
        authorized_flags.append(bool(rep.get("authorized", False)))

        for iface in rep.get("interfaces", []) or []:
            label = iface.get("chipset") or iface.get("driver") or iface.get("name")
            if label and label not in interfaces:
                interfaces.append(label)

        for net in rep.get("networks", []) or []:
            bssid = str(net.get("bssid", "")).lower()
            if not bssid:
                continue
            agg = nets.get(bssid)
            if agg is None:
                agg = AggregatedNetwork(bssid=bssid)
                nets[bssid] = agg
            agg.times_seen += 1
            if not agg.ssid and net.get("ssid"):
                agg.ssid = str(net["ssid"])
            if agg.channel is None and net.get("channel") is not None:
                agg.channel = net["channel"]
            if not agg.encryption and net.get("encryption"):
                agg.encryption = str(net["encryption"])
            sig = net.get("signal_dbm")
            if isinstance(sig, int):
                if agg.best_signal_dbm is None:
                    agg.best_signal_dbm = sig
                else:
                    agg.best_signal_dbm = max(agg.best_signal_dbm, sig)

        for cred in rep.get("credentials", []) or []:
            pwd = cred.get("password")
            if not pwd:
                continue
            key = (str(cred.get("bssid") or ""), str(cred.get("ssid") or ""), str(pwd))
            if key not in creds:
                creds[key] = AggregatedCredential(bssid=key[0], ssid=key[1], password=key[2])

        for cap in rep.get("captures", []) or []:
            if cap and cap not in captures:
                captures.append(str(cap))

    if stamps:
        summary.first_run = min(stamps)
        summary.last_run = max(stamps)
    summary.any_authorized = any(authorized_flags)
    summary.all_authorized = all(authorized_flags) if authorized_flags else False
    summary.interfaces = interfaces
    summary.networks = sorted(nets.values(), key=lambda n: (-n.times_seen, n.bssid))
    summary.credentials = list(creds.values())
    summary.captures = captures
    return summary


def load_reports(reports_dir: Path) -> list[dict]:
    """Lee y deserializa todos los ``reporte_*.json`` de ``reports_dir``.

    Los archivos ilegibles o no-JSON se omiten sin romper la agregación.
    """
    if not reports_dir.is_dir():
        return []
    out: list[dict] = []
    for path in sorted(reports_dir.glob(REPORT_GLOB)):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - un reporte corrupto no debe abortar el resto
            logger.debug("Reporte ilegible, se omite: %s (%s)", path, exc)
            continue
        if isinstance(data, dict):
            out.append(data)
    return out


def write_summary(
    summary: EngagementSummary,
    out_dir: Path,
    *,
    formats: tuple[str, ...] = ("md", "json"),
) -> list[Path]:
    """Escribe el resumen del engagement en los formatos indicados."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    written: list[Path] = []
    if "md" in formats:
        path = out_dir / f"{SUMMARY_PREFIX}_{stamp}.md"
        path.write_text(summary.to_markdown(), encoding="utf-8")
        written.append(path)
    if "json" in formats:
        path = out_dir / f"{SUMMARY_PREFIX}_{stamp}.json"
        path.write_text(summary.to_json(), encoding="utf-8")
        written.append(path)
    return written
