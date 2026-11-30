"""Dobles de prueba para la capa de ejecución de comandos.

Se ubican en el paquete (no en ``tests/``) para poder reutilizarlos tanto en la
suite de pytest como en herramientas de diagnóstico/demostración sin hardware.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from wiron.core.exceptions import ToolNotAvailableError
from wiron.core.models import CommandResult


@dataclass
class FakeCommand:
    """Respuesta predefinida para un comando que coincida con ``match``.

    ``match`` se compara como subsecuencia ordenada de tokens del ``argv``
    solicitado, de modo que ``["iw", "dev"]`` coincide con
    ``["iw", "dev"]`` y con ``["iw", "phy0", "info"]`` no (el orden importa y
    todos los tokens de ``match`` deben aparecer en orden).
    """

    match: tuple[str, ...]
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0


@dataclass
class FakeRunner:
    """Implementación de :class:`~wiron.core.shell.CommandRunner` para tests.

    Registra cada invocación en :attr:`calls` y responde según las reglas
    cargadas con :meth:`add`. Si ningún patrón coincide, devuelve un resultado
    vacío con código 0 (o lanza si el binario está marcado como ausente).
    """

    responses: list[FakeCommand] = field(default_factory=list)
    available: set[str] | None = None  # None = todo disponible
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def add(
        self,
        match: list[str],
        stdout: str = "",
        *,
        stderr: str = "",
        returncode: int = 0,
    ) -> FakeRunner:
        """Registra una respuesta simulada y devuelve ``self`` (encadenable)."""
        self.responses.append(
            FakeCommand(tuple(match), stdout=stdout, stderr=stderr, returncode=returncode)
        )
        return self

    def which(self, binary: str) -> str | None:
        base = binary.rsplit("/", 1)[-1]
        if self.available is None or base in self.available:
            return f"/usr/bin/{base}"
        return None

    @staticmethod
    def _matches(pattern: tuple[str, ...], argv: list[str]) -> bool:
        it = iter(argv)
        return all(token in it for token in pattern)

    def run(
        self,
        argv: list[str],
        *,
        timeout: float = 30.0,
        check: bool = False,
        input_text: str | None = None,
    ) -> CommandResult:
        self.calls.append(tuple(argv))
        if self.which(argv[0]) is None:
            raise ToolNotAvailableError(argv[0])

        for resp in self.responses:
            if self._matches(resp.match, argv):
                return CommandResult(
                    argv=tuple(argv),
                    returncode=resp.returncode,
                    stdout=resp.stdout,
                    stderr=resp.stderr,
                    duration_s=0.0,
                )
        return CommandResult(
            argv=tuple(argv),
            returncode=0,
            stdout="",
            stderr="",
            duration_s=0.0,
        )

    def run_timed(
        self,
        argv: list[str],
        duration_s: float,
        *,
        grace_s: float = 3.0,
    ) -> CommandResult:
        # En los tests no hay proceso real: se comporta como ``run`` (registra la
        # llamada y devuelve la respuesta configurada o un resultado vacío).
        return self.run(argv)
