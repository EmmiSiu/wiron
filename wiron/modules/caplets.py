"""Caplets de bettercap con nombre (reconocimiento/observación).

Un *caplet* es un guion de comandos de bettercap. WIRON trae un conjunto de
caplets de **solo observación** (descubrimiento de APs/clientes, red y BLE) que
se seleccionan por un nombre corto, para no tener que recordar rutas de ``.cap``
ni escribir cadenas ``-eval`` a mano. Se amplían con un ``caplets.yml`` en el
directorio de WIRON, igual que los perfiles de ataque.

Los caplets integrados **no** incluyen acciones intrusivas (ni deauth masivo ni
spoofing): solo activan la detección y una tabla periódica de lo observado. Las
operaciones intrusivas siguen pasando por las salvaguardas del resto de WIRON.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


@dataclass(slots=True, frozen=True)
class BettercapCaplet:
    """Conjunto nombrado de comandos de bettercap."""

    name: str
    description: str
    commands: tuple[str, ...]

    def eval_string(self) -> str:
        """Devuelve los comandos unidos para pasarlos con ``bettercap -eval``."""
        return "; ".join(self.commands)


# Caplets integrados de observación. El ticker refresca una tabla con lo
# detectado; ninguno ejecuta acciones ofensivas.
BUILTIN_CAPLETS: dict[str, BettercapCaplet] = {
    "wifi-recon": BettercapCaplet(
        "wifi-recon",
        "Descubre APs y clientes 802.11 (requiere la interfaz en modo monitor).",
        (
            "wifi.recon on",
            "set ticker.commands 'clear; wifi.show'",
            "set ticker.period 5",
            "ticker on",
        ),
    ),
    "net-recon": BettercapCaplet(
        "net-recon",
        "Descubre hosts en la red local conectada (interfaz en modo managed).",
        (
            "net.recon on",
            "net.probe on",
            "set ticker.commands 'clear; net.show'",
            "set ticker.period 5",
            "ticker on",
        ),
    ),
    "ble-recon": BettercapCaplet(
        "ble-recon",
        "Descubre dispositivos BLE cercanos (requiere adaptador Bluetooth LE).",
        (
            "ble.recon on",
            "set ticker.commands 'clear; ble.show'",
            "set ticker.period 5",
            "ticker on",
        ),
    ),
}


def list_caplets(extra_dir: Path | None = None) -> dict[str, BettercapCaplet]:
    """Devuelve los caplets integrados más los de ``caplets.yml`` si existe."""
    caplets = dict(BUILTIN_CAPLETS)
    if extra_dir is not None:
        caplets.update(_load_yaml_caplets(extra_dir / "caplets.yml"))
    return caplets


def get_caplet(name: str, extra_dir: Path | None = None) -> BettercapCaplet | None:
    """Devuelve el caplet con nombre ``name`` o ``None`` si no es uno integrado.

    Se usa para distinguir un nombre de caplet de WIRON de una ruta de archivo
    ``.cap`` que el operador pase directamente.
    """
    return list_caplets(extra_dir).get(name)


def _load_yaml_caplets(path: Path) -> dict[str, BettercapCaplet]:
    if not path.is_file():
        return {}
    try:
        import yaml

        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - caplet externo malformado no debe romper
        return {}

    out: dict[str, BettercapCaplet] = {}
    for name, cfg in data.items():
        if not isinstance(cfg, dict) or not _NAME_RE.match(str(name)):
            continue
        raw_cmds = cfg.get("commands", [])
        if isinstance(raw_cmds, str):
            raw_cmds = [raw_cmds]
        commands = tuple(str(c) for c in raw_cmds if str(c).strip())
        if not commands:
            continue
        out[str(name)] = BettercapCaplet(
            name=str(name),
            description=str(cfg.get("description", "")),
            commands=commands,
        )
    return out
