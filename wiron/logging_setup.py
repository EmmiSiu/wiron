"""Configuración de logging de WIRON.

Combina salida a consola (con Rich si está disponible) y un fichero rotativo en
``logs/`` para trazabilidad del engagement. La configuración es idempotente:
llamar varias veces no duplica handlers.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

_CONFIGURED = False


def setup_logging(
    *,
    level: int = logging.INFO,
    log_dir: Path | None = None,
    use_rich: bool = True,
) -> None:
    """Configura el logging raíz una sola vez por proceso."""
    global _CONFIGURED
    if _CONFIGURED:
        return

    root = logging.getLogger()
    root.setLevel(level)

    # --- Consola ---
    console_handler: logging.Handler
    if use_rich:
        try:
            from rich.logging import RichHandler

            console_handler = RichHandler(rich_tracebacks=True, show_path=False)
            console_handler.setFormatter(logging.Formatter("%(message)s", datefmt="[%X]"))
        except Exception:  # noqa: BLE001 - fallback si rich no está
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
            )
    else:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
        )
    root.addHandler(console_handler)

    # --- Fichero rotativo ---
    if log_dir is not None:
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                log_dir / "wiron.log",
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
            )
            root.addHandler(file_handler)
        except OSError:
            # Sin permisos de escritura: continuar solo con consola.
            pass

    _CONFIGURED = True
