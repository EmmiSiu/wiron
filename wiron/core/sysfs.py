"""Lectura de información de interfaces desde ``/sys`` y ``/proc``.

Se abstrae tras una clase con raíz configurable para poder testear el parseo
apuntando a un árbol de ficheros falso, sin tocar el ``/sys`` real.
"""

from __future__ import annotations

from pathlib import Path


class SysfsReader:
    """Accede a metadatos de red expuestos por el kernel en sysfs.

    Parameters
    ----------
    root:
        Raíz del sistema de ficheros virtual. Por defecto ``/sys``; en tests se
        apunta a un directorio temporal con la estructura simulada.
    """

    def __init__(self, root: str | Path = "/sys") -> None:
        self.root = Path(root)

    def _net_dir(self, interface: str) -> Path:
        return self.root / "class" / "net" / interface

    def driver(self, interface: str) -> str | None:
        """Nombre del driver del kernel (p. ej. ``ath9k_htc``, ``rtl8812au``)."""
        link = self._net_dir(interface) / "device" / "driver"
        try:
            if link.is_symlink():
                return link.readlink().name
            if link.exists():
                return link.resolve().name
        except OSError:
            return None
        return None

    def is_usb(self, interface: str) -> bool:
        """Heurística: ``True`` si el adaptador cuelga del bus USB."""
        dev = self._net_dir(interface) / "device"
        try:
            resolved = dev.resolve()
        except OSError:
            return False
        return "usb" in str(resolved).lower()

    def mac(self, interface: str) -> str | None:
        """MAC actual leída de ``address`` (puede diferir de la de fábrica)."""
        path = self._net_dir(interface) / "address"
        try:
            return path.read_text(encoding="ascii").strip() or None
        except OSError:
            return None

    def operstate_up(self, interface: str) -> bool:
        """``True`` si ``operstate`` no es ``down`` (best-effort)."""
        path = self._net_dir(interface) / "operstate"
        try:
            state = path.read_text(encoding="ascii").strip().lower()
        except OSError:
            return False
        return state not in {"down", "", "unknown"}
