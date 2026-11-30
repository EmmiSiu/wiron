"""Tests de la capa de ejecución segura de comandos."""

from __future__ import annotations

import sys

import pytest

from wiron.core.exceptions import CommandError, ToolNotAvailableError
from wiron.core.shell import SubprocessRunner, _validate_argv
from wiron.core.testing import FakeRunner


def test_validate_argv_rejects_empty():
    with pytest.raises(ValueError):
        _validate_argv([])


def test_validate_argv_rejects_nul_byte():
    with pytest.raises(ValueError):
        _validate_argv(["echo", "a\x00b"])


def test_validate_argv_rejects_non_str():
    with pytest.raises(TypeError):
        _validate_argv(["echo", 123])  # type: ignore[list-item]


def test_allowlist_blocks_unknown_binary():
    runner = SubprocessRunner(allowlist={"iw"})
    with pytest.raises(ToolNotAvailableError):
        runner.run(["rm", "-rf", "/"])


def test_dry_run_does_not_execute():
    runner = SubprocessRunner(dry_run=True)
    result = runner.run(["iw", "dev"])
    assert result.ok
    assert result.stdout == ""


def test_missing_binary_raises():
    runner = SubprocessRunner()
    with pytest.raises(ToolNotAvailableError):
        runner.run(["definitely-not-a-real-binary-xyz"])


def test_real_echo_runs_and_measures_duration():
    runner = SubprocessRunner()
    # Usa el propio intérprete para ser portable entre Linux y Windows.
    result = runner.run([sys.executable, "-c", "print('hola')"])
    assert result.ok
    assert "hola" in result.stdout
    assert result.duration_s >= 0.0


def test_check_raises_on_nonzero():
    runner = SubprocessRunner()
    with pytest.raises(CommandError):
        runner.run([sys.executable, "-c", "import sys; sys.exit(3)"], check=True)


def test_timeout_raises_command_error():
    runner = SubprocessRunner()
    with pytest.raises(CommandError):
        runner.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)


def test_fake_runner_records_calls():
    runner = FakeRunner().add(["iw", "dev"], "salida")
    res = runner.run(["iw", "dev"])
    assert res.stdout == "salida"
    assert runner.calls == [("iw", "dev")]


def test_run_timed_finishes_before_deadline():
    runner = SubprocessRunner()
    res = runner.run_timed([sys.executable, "-c", "print('ok')"], 5.0)
    assert res.ok and "ok" in res.stdout


def test_run_timed_terminates_long_process():
    import time

    runner = SubprocessRunner()
    start = time.monotonic()
    # Proceso que dormiría 10s: debe terminarse al vencer el plazo, no colgarse.
    runner.run_timed([sys.executable, "-c", "import time; time.sleep(10)"], 0.3, grace_s=0.3)
    assert time.monotonic() - start < 5.0


def test_run_timed_dry_run():
    runner = SubprocessRunner(dry_run=True)
    res = runner.run_timed(["airodump-ng", "wlan0mon"], 10.0)
    assert res.ok and res.stdout == ""
