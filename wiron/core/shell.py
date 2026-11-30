"""Ejecución **segura** de comandos del sistema.

Esta es la pieza más sensible de WIRON desde el punto de vista de seguridad:
toda interacción con herramientas externas pasa por aquí. Principios:

1. **Nunca** se usa ``shell=True``. Los comandos se pasan como lista de
   argumentos (``argv``), de modo que no hay interpretación de metacaracteres
   del shell ni posibilidad de *command injection* a través de un SSID, BSSID
   o nombre de interfaz controlado por un tercero.
2. Cada argumento se valida: debe ser ``str`` y no contener bytes NUL.
3. El ejecutable se resuelve y valida; opcionalmente se restringe a una
   *allowlist* de binarios conocidos.
4. Todo comando tiene *timeout*. Se mide la duración (útil para las métricas de
   rendimiento del proyecto).
5. La ejecución está detrás de una abstracción (:class:`CommandRunner`) para
   poder inyectar un doble de prueba (:class:`wiron.core.testing.FakeRunner`)
   y testear toda la lógica sin hardware ni privilegios.
"""

from __future__ import annotations

import logging
import shutil
import subprocess  # noqa: S404  (uso intencional y controlado; sin shell=True)
import time
from typing import Protocol, runtime_checkable

from wiron.core.exceptions import CommandError, ToolNotAvailableError
from wiron.core.models import CommandResult

logger = logging.getLogger(__name__)

# Timeout por defecto para comandos de corta duración (detección, cambios de
# modo...). Los comandos de larga duración (airodump, wifite) usan su propio
# control de ciclo de vida y no deben ejecutarse con este runner bloqueante.
DEFAULT_TIMEOUT_S = 30.0


def _validate_argv(argv: list[str]) -> None:
    """Valida la forma de ``argv`` antes de ejecutar.

    Rechaza entradas que no sean cadenas o que contengan el byte NUL (que
    ``subprocess`` rechazaría de todos modos, pero preferimos un error claro).
    """
    if not argv:
        raise ValueError("argv no puede estar vacío")
    for i, arg in enumerate(argv):
        if not isinstance(arg, str):
            raise TypeError(f"argv[{i}] debe ser str, no {type(arg).__name__}")
        if "\x00" in arg:
            raise ValueError(f"argv[{i}] contiene un byte NUL, lo cual no está permitido")


@runtime_checkable
class CommandRunner(Protocol):
    """Contrato para ejecutar comandos del sistema.

    Permite sustituir la implementación real por un doble en los tests.
    """

    def run(
        self,
        argv: list[str],
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        check: bool = False,
        input_text: str | None = None,
    ) -> CommandResult:
        """Ejecuta ``argv`` y devuelve un :class:`CommandResult`."""
        ...

    def run_timed(
        self,
        argv: list[str],
        duration_s: float,
        *,
        grace_s: float = 3.0,
    ) -> CommandResult:
        """Ejecuta un proceso de larga duración acotado por tiempo.

        Tras ``duration_s`` segundos se termina ordenadamente (SIGTERM) para que
        el proceso cierre sus ficheros (CSV/pcapng), y solo se fuerza (SIGKILL)
        si no responde en ``grace_s``.
        """
        ...

    def which(self, binary: str) -> str | None:
        """Devuelve la ruta del binario si está en el PATH, o ``None``."""
        ...


class SubprocessRunner:
    """Implementación real de :class:`CommandRunner` basada en ``subprocess``.

    Parameters
    ----------
    allowlist:
        Si se proporciona, solo se permite ejecutar binarios cuyo nombre base
        esté en el conjunto. Es una defensa en profundidad: reduce el impacto
        si alguna capa superior construyera un ``argv`` inesperado.
    dry_run:
        Si es ``True``, no se ejecuta nada: se registra el comando y se devuelve
        un resultado vacío con código 0. Útil para previsualizar acciones
        intrusivas (p. ej. deauth) antes de lanzarlas de verdad.
    """

    def __init__(
        self,
        *,
        allowlist: set[str] | None = None,
        dry_run: bool = False,
    ) -> None:
        self._allowlist = allowlist
        self.dry_run = dry_run

    def which(self, binary: str) -> str | None:
        return shutil.which(binary)

    def _check_allowed(self, binary: str) -> None:
        if self._allowlist is None:
            return
        base = binary.rsplit("/", 1)[-1]
        if base not in self._allowlist:
            raise ToolNotAvailableError(
                binary,
                hint=f"El binario no está en la allowlist de WIRON: {sorted(self._allowlist)}",
            )

    def run(
        self,
        argv: list[str],
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        check: bool = False,
        input_text: str | None = None,
    ) -> CommandResult:
        _validate_argv(argv)
        binary = argv[0]
        self._check_allowed(binary)

        # En dry-run no se ejecuta ni se exige que el binario exista: el objetivo
        # es previsualizar la acción (p. ej. un deauth) en cualquier host.
        if self.dry_run:
            logger.info("[dry-run] %s", " ".join(argv))
            return CommandResult(
                argv=tuple(argv),
                returncode=0,
                stdout="",
                stderr="",
                duration_s=0.0,
            )

        resolved = self.which(binary) if "/" not in binary else binary
        if resolved is None:
            raise ToolNotAvailableError(binary)

        real_argv = [resolved, *argv[1:]]

        logger.debug("Ejecutando: %s", " ".join(argv))
        start = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603  (argv como lista, sin shell=True)
                real_argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                input=input_text,
                check=False,
            )
        except FileNotFoundError as exc:  # pragma: no cover - carrera rara
            raise ToolNotAvailableError(binary) from exc
        except subprocess.TimeoutExpired as exc:
            duration = time.monotonic() - start
            raise CommandError(
                f"El comando excedió el timeout de {timeout}s: {' '.join(argv)}",
                argv=argv,
                stderr=(exc.stderr or b"").decode(errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or ""),
            ) from exc

        duration = time.monotonic() - start
        result = CommandResult(
            argv=tuple(argv),
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration_s=duration,
        )

        if check and not result.ok:
            raise CommandError(
                f"El comando falló (código {result.returncode}): {' '.join(argv)}",
                argv=argv,
                returncode=result.returncode,
                stderr=result.stderr,
            )
        return result

    def run_timed(
        self,
        argv: list[str],
        duration_s: float,
        *,
        grace_s: float = 3.0,
    ) -> CommandResult:
        _validate_argv(argv)
        binary = argv[0]
        self._check_allowed(binary)

        if self.dry_run:
            logger.info("[dry-run] (%.0fs) %s", duration_s, " ".join(argv))
            return CommandResult(tuple(argv), 0, "", "", 0.0)

        resolved = self.which(binary) if "/" not in binary else binary
        if resolved is None:
            raise ToolNotAvailableError(binary)
        real_argv = [resolved, *argv[1:]]

        logger.debug("Ejecutando (acotado %.0fs): %s", duration_s, " ".join(argv))
        start = time.monotonic()
        # Popen permite controlar la terminación: dejamos correr el proceso el
        # tiempo deseado y luego lo paramos con SIGTERM (graceful) → SIGKILL.
        proc = subprocess.Popen(  # noqa: S603  (argv como lista, sin shell=True)
            real_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=duration_s)
        except subprocess.TimeoutExpired:
            proc.terminate()  # SIGTERM: deja que cierre CSV/pcapng
            try:
                stdout, stderr = proc.communicate(timeout=grace_s)
            except subprocess.TimeoutExpired:
                proc.kill()  # SIGKILL como último recurso
                stdout, stderr = proc.communicate()

        return CommandResult(
            argv=tuple(argv),
            returncode=proc.returncode if proc.returncode is not None else 0,
            stdout=stdout or "",
            stderr=stderr or "",
            duration_s=time.monotonic() - start,
        )


def default_runner() -> SubprocessRunner:
    """Devuelve el runner real por defecto (sin allowlist, sin dry-run)."""
    return SubprocessRunner()
