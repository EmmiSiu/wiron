"""Configuración y rutas de trabajo de WIRON.

Centraliza dónde se escriben capturas, reportes, logs y wordlists. La raíz se
resuelve en este orden:

1. Variable de entorno ``WIRON_HOME`` (si está definida).
2. El directorio actual, si contiene una carpeta ``captures`` (ejecución desde
   el repo).
3. ``~/.local/share/wiron`` como ubicación estable del usuario.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ENV_HOME = "WIRON_HOME"
# Variable que el usuario define para declarar que tiene autorización explícita.
ENV_AUTHORIZED = "WIRON_I_HAVE_AUTHORIZATION"


def _resolve_home() -> Path:
    env = os.environ.get(ENV_HOME)
    if env:
        return Path(env).expanduser()
    cwd = Path.cwd()
    if (cwd / "captures").is_dir() or (cwd / "pyproject.toml").is_file():
        return cwd
    return Path.home() / ".local" / "share" / "wiron"


@dataclass(slots=True)
class Config:
    """Rutas de trabajo derivadas de la raíz de WIRON."""

    home: Path

    @property
    def captures_dir(self) -> Path:
        return self.home / "captures"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    @property
    def wordlists_dir(self) -> Path:
        return self.home / "wordlists"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def scope_file(self) -> Path:
        return self.home / "scope.yml"

    def ensure_dirs(self) -> None:
        """Crea los directorios de trabajo si no existen."""
        for path in (self.captures_dir, self.reports_dir, self.wordlists_dir, self.logs_dir):
            path.mkdir(parents=True, exist_ok=True)


def load_config() -> Config:
    """Devuelve la configuración resuelta para la ejecución actual."""
    return Config(home=_resolve_home())
