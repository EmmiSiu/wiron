"""Perfiles de ataque reutilizables.

Un perfil agrupa parámetros del flujo guiado (duración de captura, canal,
wordlist, si ataca) bajo un nombre, para repetir auditorías de forma coherente.
Se pueden ampliar desde un ``profiles.yml`` en el directorio de WIRON.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True, frozen=True)
class AttackProfile:
    """Conjunto nombrado de parámetros para el flujo guiado."""

    name: str
    description: str
    duration_s: float = 60.0
    channel: int | None = None
    wordlist: str = "rockyou.txt"
    do_attack: bool = True


# Perfiles integrados. Todos operan dentro de las salvaguardas (autorización +
# scope); solo cambian parámetros, nunca el control ético.
BUILTIN_PROFILES: dict[str, AttackProfile] = {
    "recon": AttackProfile(
        "recon", "Solo reconocimiento: hasta la prueba de inyección, sin capturar.",
        duration_s=20.0, do_attack=False,
    ),
    "pmkid-quick": AttackProfile(
        "pmkid-quick", "Captura PMKID rápida (30s) + crack con rockyou.",
        duration_s=30.0,
    ),
    "pmkid-thorough": AttackProfile(
        "pmkid-thorough", "Captura PMKID larga (120s) + crack con rockyou.",
        duration_s=120.0,
    ),
}


def list_profiles(extra_dir: Path | None = None) -> dict[str, AttackProfile]:
    """Devuelve los perfiles integrados más los de ``profiles.yml`` si existe."""
    profiles = dict(BUILTIN_PROFILES)
    if extra_dir is not None:
        path = extra_dir / "profiles.yml"
        profiles.update(_load_yaml_profiles(path))
    return profiles


def get_profile(name: str, extra_dir: Path | None = None) -> AttackProfile:
    """Obtiene un perfil por nombre. Lanza ``KeyError`` si no existe."""
    profiles = list_profiles(extra_dir)
    if name not in profiles:
        raise KeyError(f"Perfil desconocido: {name!r}. Disponibles: {sorted(profiles)}")
    return profiles[name]


def _load_yaml_profiles(path: Path) -> dict[str, AttackProfile]:
    if not path.is_file():
        return {}
    try:
        import yaml

        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - perfil externo malformado no debe romper
        return {}

    out: dict[str, AttackProfile] = {}
    for name, cfg in data.items():
        if not isinstance(cfg, dict):
            continue
        out[name] = AttackProfile(
            name=name,
            description=str(cfg.get("description", "")),
            duration_s=float(cfg.get("duration_s", 60.0)),
            channel=cfg.get("channel"),
            wordlist=str(cfg.get("wordlist", "rockyou.txt")),
            do_attack=bool(cfg.get("do_attack", True)),
        )
    return out
