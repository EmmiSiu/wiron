#!/usr/bin/env python3
"""Punto de entrada de conveniencia de WIRON.

Permite ``python main.py ...`` sin instalar el paquete. Para un uso normal se
recomienda instalarlo (``pip install -e .``) y usar el comando ``wiron``.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Asegura que el paquete sea importable al ejecutarse desde el repo sin instalar.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from wiron.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
