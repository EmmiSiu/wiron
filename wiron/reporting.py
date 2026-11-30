"""Generación de reportes del engagement (Markdown y JSON).

Serializa de forma pura los resultados de una auditoría (interfaces, redes,
capturas, credenciales, prueba de inyección) a formatos legibles y procesables.
El reporte incluye siempre el aviso legal y deja constancia de si se declaró
autorización, como registro del engagement.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from wiron import __version__
from wiron.core.injection import InjectionTestResult
from wiron.core.models import Network, WifiInterface
from wiron.disclaimer import SHORT_BANNER
from wiron.modules.hashcat import CrackResult
from wiron.modules.reaver import WpsAttackResult


def _utcnow_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class EngagementReport:
    """Agrega los resultados de una auditoría para su serialización."""

    title: str = "Reporte de auditoría WIRON"
    generated_at: str = field(default_factory=_utcnow_iso)
    tool_version: str = __version__
    authorized: bool = False
    scope_defined: bool = False
    interfaces: list[WifiInterface] = field(default_factory=list)
    networks: list[Network] = field(default_factory=list)
    captures: list[str] = field(default_factory=list)
    credentials: list[CrackResult] = field(default_factory=list)
    injection: InjectionTestResult | None = None
    wps: list[WpsAttackResult] = field(default_factory=list)
    notes: str = ""

    # ------------------------------------------------------------------ #
    #  Serialización
    # ------------------------------------------------------------------ #
    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "tool_version": self.tool_version,
            "disclaimer": SHORT_BANNER,
            "authorized": self.authorized,
            "scope_defined": self.scope_defined,
            "interfaces": [
                {
                    "name": i.name,
                    "driver": i.driver,
                    "chipset": i.chipset,
                    "mode": i.mode.value,
                    "supports_monitor": i.supports_monitor,
                    "supports_injection": i.supports_injection,
                    "injection_likely": i.injection_likely,
                    "bands": [b.value for b in i.bands],
                    "is_usb": i.is_usb,
                }
                for i in self.interfaces
            ],
            "networks": [
                {
                    "bssid": n.bssid,
                    "ssid": n.ssid,
                    "channel": n.channel,
                    "encryption": n.encryption,
                    "signal_dbm": n.signal_dbm,
                    "clients": list(n.clients),
                }
                for n in self.networks
            ],
            "captures": list(self.captures),
            "credentials": [
                {"bssid": c.bssid, "ssid": c.ssid, "password": c.password}
                for c in self.credentials
            ],
            "injection": (
                {
                    "interface": self.injection.interface,
                    "working": self.injection.working,
                    "responsive_aps": self.injection.responsive_aps,
                    "best_percentage": self.injection.best_percentage,
                }
                if self.injection
                else None
            ),
            "wps": [
                {
                    "bssid": w.bssid,
                    "success": w.success,
                    "pin": w.pin,
                    "psk": w.psk,
                    "ssid": w.ssid,
                }
                for w in self.wps
            ],
            "notes": self.notes,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# {self.title}")
        lines.append("")
        lines.append(f"> {SHORT_BANNER}")
        lines.append("")
        lines.append(f"- **Generado:** {self.generated_at}")
        lines.append(f"- **Versión WIRON:** {self.tool_version}")
        lines.append(f"- **Autorización declarada:** {'sí' if self.authorized else 'NO'}")
        lines.append(f"- **Alcance (scope) definido:** {'sí' if self.scope_defined else 'no'}")
        lines.append("")

        lines.append("## Interfaces")
        if self.interfaces:
            lines.append("| Interfaz | Chipset/Driver | Modo | Monitor | Inyección |")
            lines.append("|---|---|---|---|---|")
            for i in self.interfaces:
                mon = "sí" if i.supports_monitor else "no"
                chip = i.chipset or i.driver or "—"
                inj = i.injection_label
                lines.append(f"| {i.name} | {chip} | {i.mode.value} | {mon} | {inj} |")
            if any(i.injection_label == "probable" for i in self.interfaces):
                lines.append("")
                lines.append(
                    '_Inyección "probable" = estimación por el driver, sin test. '
                    "Confírmala con `wiron inject-test`._"
                )
        else:
            lines.append("_Sin interfaces registradas._")
        lines.append("")

        lines.append("## Redes detectadas")
        if self.networks:
            lines.append("| BSSID | SSID | Canal | Cifrado | Señal (dBm) | Clientes |")
            lines.append("|---|---|---|---|---|---|")
            for n in self.networks:
                lines.append(
                    f"| {n.bssid} | {n.ssid or '<oculto>'} | {n.channel} | "
                    f"{n.encryption} | {n.signal_dbm} | {len(n.clients)} |"
                )
        else:
            lines.append("_Sin redes registradas._")
        lines.append("")

        if self.injection is not None:
            injr = self.injection
            lines.append("## Prueba de inyección")
            lines.append(f"- Interfaz: {injr.interface}")
            lines.append(f"- Funciona: {'sí' if injr.working else 'no'}")
            lines.append(f"- AP que responden: {injr.responsive_aps}")
            lines.append(f"- Mejor porcentaje: {injr.best_percentage}%")
            lines.append("")

        if self.wps:
            lines.append("## WPS")
            lines.append("| BSSID | SSID | Éxito | PIN | PSK |")
            lines.append("|---|---|---|---|---|")
            for w in self.wps:
                ok = "sí" if w.success else "no"
                lines.append(
                    f"| {w.bssid} | {w.ssid or '?'} | {ok} | {w.pin or '—'} | {w.psk or '—'} |"
                )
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

        if self.captures:
            lines.append("## Capturas")
            for cap in self.captures:
                lines.append(f"- `{cap}`")
            lines.append("")

        if self.notes:
            lines.append("## Notas")
            lines.append(self.notes)
            lines.append("")

        return "\n".join(lines)


def write_report(
    report: EngagementReport,
    reports_dir: Path,
    *,
    formats: tuple[str, ...] = ("md", "json"),
) -> list[Path]:
    """Escribe el reporte en los formatos indicados. Devuelve las rutas creadas."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    written: list[Path] = []
    if "md" in formats:
        path = reports_dir / f"reporte_{stamp}.md"
        path.write_text(report.to_markdown(), encoding="utf-8")
        written.append(path)
    if "json" in formats:
        path = reports_dir / f"reporte_{stamp}.json"
        path.write_text(report.to_json(), encoding="utf-8")
        written.append(path)
    return written
