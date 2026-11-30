"""Catálogo de herramientas de pentesting WiFi integradas por WIRON.

Es la fuente única de verdad sobre qué herramientas usa el framework, a qué
paquete apt pertenecen y para qué sirven. Lo consumen tanto la pantalla de
diagnóstico de la TUI/CLI (mostrar instaladas vs. faltantes) como la
documentación del instalador.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class ToolInfo:
    """Metadatos de una herramienta externa integrada."""

    name: str
    binary: str
    apt_package: str
    category: str
    description: str


# Nota: el binario principal se usa para comprobar disponibilidad con `which`.
TOOL_CATALOG: tuple[ToolInfo, ...] = (
    # --- Suite aircrack-ng ---
    ToolInfo("aircrack-ng", "aircrack-ng", "aircrack-ng", "cracking",
             "Cracking WEP/WPA-PSK offline a partir de capturas."),
    ToolInfo("airodump-ng", "airodump-ng", "aircrack-ng", "escaneo",
             "Escaneo de redes 802.11 y captura de handshakes."),
    ToolInfo("aireplay-ng", "aireplay-ng", "aircrack-ng", "inyeccion",
             "Inyección de paquetes y deauth controlado."),
    ToolInfo("airmon-ng", "airmon-ng", "aircrack-ng", "monitor",
             "Gestión de modo monitor (fallback del método iw)."),
    # --- Capturas modernas PMKID/handshake ---
    ToolInfo("hcxdumptool", "hcxdumptool", "hcxdumptool", "captura",
             "Captura de PMKID y handshakes sin deauth clásico."),
    ToolInfo("hcxpcapngtool", "hcxpcapngtool", "hcxtools", "conversion",
             "Conversión de capturas a formato hashcat 22000."),
    # --- Cracking GPU ---
    ToolInfo("hashcat", "hashcat", "hashcat", "cracking",
             "Cracking acelerado por GPU (modo 22000 para WPA)."),
    # --- WPS ---
    ToolInfo("wash", "wash", "reaver", "wps",
             "Descubre APs con WPS habilitado (versión y estado de bloqueo)."),
    ToolInfo("reaver", "reaver", "reaver", "wps",
             "Ataque a WPS por PIN (Pixie Dust y fuerza bruta)."),
    ToolInfo("bully", "bully", "bully", "wps",
             "Alternativa a reaver para ataques WPS."),
    ToolInfo("pixiewps", "pixiewps", "pixiewps", "wps",
             "Explotación offline de WPS (Pixie Dust)."),
    # --- Suites/automatización ---
    ToolInfo("wifite", "wifite", "wifite", "automatizacion",
             "Automatiza auditoría WPA/WPS/WEP sobre múltiples objetivos."),
    ToolInfo("bettercap", "bettercap", "bettercap", "mitm",
             "Framework de reconocimiento y MITM en red."),
    ToolInfo("kismet", "kismet", "kismet", "escaneo",
             "Detector/sniffer 802.11 pasivo y wardriving."),
    # --- Utilidades de bajo nivel ---
    ToolInfo("mdk4", "mdk4", "mdk4", "stress",
             "Pruebas de estrés y fuzzing 802.11."),
    ToolInfo("macchanger", "macchanger", "macchanger", "utilidad",
             "Cambio de dirección MAC de la interfaz."),
    ToolInfo("hostapd", "hostapd", "hostapd", "ap",
             "Creación de puntos de acceso (rogue AP / pruebas)."),
    ToolInfo("iw", "iw", "iw", "monitor",
             "Configuración 802.11 nl80211 (detección y modo monitor)."),
)


def tools_by_category() -> dict[str, list[ToolInfo]]:
    """Agrupa el catálogo por categoría (orden de inserción preservado)."""
    grouped: dict[str, list[ToolInfo]] = {}
    for tool in TOOL_CATALOG:
        grouped.setdefault(tool.category, []).append(tool)
    return grouped
