"""Controles de autorización del engagement (salvaguardas éticas).

WIRON exige una confirmación explícita de autorización antes de permitir
acciones intrusivas (deauth, ataques WPS, etc.). Además soporta un *alcance*
(scope) opcional: un fichero ``scope.yml`` donde se declaran los BSSID/SSID
sobre los que se tiene permiso. Si el scope está definido, cualquier acción
intrusiva contra un objetivo fuera de él se bloquea.

Esto no es una barrera criptográfica —es imposible impedir el mal uso de una
herramienta local— pero obliga a un paso consciente y deja constancia de la
intención, que es el objetivo de una salvaguarda ética.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from wiron.config import ENV_AUTHORIZED
from wiron.core.exceptions import AuthorizationError

logger = logging.getLogger(__name__)

_TRUTHY = {"1", "true", "yes", "si", "sí", "y"}


def _normalize_mac(value: str) -> str:
    return value.strip().lower().replace("-", ":")


def is_acknowledged() -> bool:
    """``True`` si el usuario declaró autorización vía variable de entorno."""
    return os.environ.get(ENV_AUTHORIZED, "").strip().lower() in _TRUTHY


def require_acknowledgement() -> None:
    """Lanza :class:`AuthorizationError` si no hay declaración de autorización."""
    if not is_acknowledged():
        raise AuthorizationError(
            "Acción intrusiva bloqueada: no se ha declarado autorización. "
            f"Define {ENV_AUTHORIZED}=yes solo si tienes permiso explícito y por "
            "escrito para auditar el objetivo."
        )


@dataclass(slots=True)
class EngagementScope:
    """Alcance autorizado del engagement."""

    authorized_bssids: frozenset[str] = field(default_factory=frozenset)
    authorized_ssids: frozenset[str] = field(default_factory=frozenset)
    defined: bool = False

    def allows(self, *, bssid: str | None = None, ssid: str | None = None) -> bool:
        """Indica si el objetivo está dentro del alcance autorizado.

        Si el scope no está definido (``defined`` es ``False``) se delega la
        decisión al control de autorización global y esta función devuelve
        ``True`` (no restringe por sí sola).
        """
        if not self.defined:
            return True
        if bssid and _normalize_mac(bssid) in self.authorized_bssids:
            return True
        return bool(ssid and ssid in self.authorized_ssids)


def load_scope(path: Path) -> EngagementScope:
    """Carga el alcance desde un ``scope.yml``. Si no existe, devuelve uno vacío.

    Formato esperado::

        authorized_bssids:
          - "AA:BB:CC:DD:EE:FF"
        authorized_ssids:
          - "MI_RED_DE_PRUEBAS"
    """
    if not path.is_file():
        return EngagementScope()

    try:
        import yaml

        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001
        logger.warning("No se pudo cargar el scope %s: %s", path, exc)
        return EngagementScope()

    bssids = frozenset(_normalize_mac(b) for b in data.get("authorized_bssids", []) or [])
    ssids = frozenset(str(s) for s in data.get("authorized_ssids", []) or [])
    return EngagementScope(authorized_bssids=bssids, authorized_ssids=ssids, defined=True)


def ensure_target_authorized(
    scope: EngagementScope,
    *,
    bssid: str | None = None,
    ssid: str | None = None,
) -> None:
    """Valida una acción intrusiva: requiere declaración global y, si hay scope,
    que el objetivo esté dentro de él."""
    require_acknowledgement()
    if not scope.allows(bssid=bssid, ssid=ssid):
        target = bssid or ssid or "<desconocido>"
        raise AuthorizationError(
            f"Objetivo fuera del alcance autorizado (scope.yml): {target}. "
            "Añádelo al scope solo si tienes permiso explícito."
        )
