"""Gestión de wordlists.

Localiza diccionarios en el directorio de WIRON y en ubicaciones habituales del
sistema (Kali), y resuelve una wordlist por nombre o ruta para alimentar el
cracking (aircrack-ng / hashcat).
"""

from __future__ import annotations

from pathlib import Path

from wiron.config import Config

# Ubicaciones habituales de wordlists en Kali/Debian.
SYSTEM_WORDLIST_DIRS = (
    Path("/usr/share/wordlists"),
    Path("/usr/share/seclists/Passwords"),
)


def list_wordlists(config: Config) -> list[Path]:
    """Lista wordlists disponibles (directorio de WIRON + sistema), sin duplicar.

    Se devuelven ordenadas y de-duplicadas por ruta resuelta.
    """
    found: dict[Path, None] = {}
    search_dirs = [config.wordlists_dir, *SYSTEM_WORDLIST_DIRS]
    for d in search_dirs:
        try:
            if not d.is_dir():
                continue
            for path in sorted(d.iterdir()):
                if path.is_file() and path.suffix.lower() in {".txt", ".lst", ".dict", ""}:
                    found.setdefault(path.resolve(), None)
        except OSError:
            continue
    return list(found)


def resolve_wordlist(name_or_path: str, config: Config) -> Path:
    """Resuelve una wordlist por ruta o por nombre.

    Orden de búsqueda: ruta tal cual → directorio de WIRON → directorios del
    sistema. Lanza ``FileNotFoundError`` si no se encuentra.
    """
    direct = Path(name_or_path).expanduser()
    if direct.is_file():
        return direct

    candidates = [config.wordlists_dir / name_or_path]
    candidates += [d / name_or_path for d in SYSTEM_WORDLIST_DIRS]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    raise FileNotFoundError(f"No se encontró la wordlist: {name_or_path!r}")
