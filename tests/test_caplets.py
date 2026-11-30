"""Tests de los caplets de bettercap con nombre."""

from __future__ import annotations

import pytest

from wiron.modules.caplets import (
    BUILTIN_CAPLETS,
    BettercapCaplet,
    get_caplet,
    list_caplets,
)


def test_builtin_caplets_present():
    assert {"wifi-recon", "net-recon", "ble-recon"} <= set(BUILTIN_CAPLETS)


def test_eval_string_joins_commands():
    cap = BettercapCaplet("x", "desc", ("a on", "b off"))
    assert cap.eval_string() == "a on; b off"


def test_wifi_recon_is_observation_only():
    cmds = " ".join(BUILTIN_CAPLETS["wifi-recon"].commands).lower()
    assert "wifi.recon on" in cmds
    # No debe ejecutar acciones ofensivas.
    assert "deauth" not in cmds and "spoof" not in cmds


def test_get_caplet_known_and_unknown():
    assert get_caplet("wifi-recon") is BUILTIN_CAPLETS["wifi-recon"]
    assert get_caplet("no-existe") is None
    assert get_caplet("/ruta/a/mi.cap") is None  # una ruta no es un caplet con nombre


def test_yaml_caplets_extend_and_override(tmp_path):
    (tmp_path / "caplets.yml").write_text(
        "mi-recon:\n"
        "  description: Recon propio\n"
        "  commands:\n"
        "    - wifi.recon on\n"
        "    - wifi.show\n"
        "solo-string:\n"
        "  commands: net.show\n",  # un string se normaliza a lista
        encoding="utf-8",
    )
    caplets = list_caplets(tmp_path)
    assert "mi-recon" in caplets
    assert caplets["mi-recon"].commands == ("wifi.recon on", "wifi.show")
    assert caplets["solo-string"].commands == ("net.show",)
    # Los integrados siguen presentes.
    assert "wifi-recon" in caplets


def test_yaml_caplets_skip_malformed(tmp_path):
    (tmp_path / "caplets.yml").write_text(
        "sin-comandos:\n"
        "  description: no tiene commands\n"
        "mal nombre:\n"  # nombre inválido (espacio)
        "  commands: [x]\n"
        "no-es-dict: 123\n",
        encoding="utf-8",
    )
    caplets = list_caplets(tmp_path)
    assert "sin-comandos" not in caplets
    assert "mal nombre" not in caplets
    assert "no-es-dict" not in caplets


def test_yaml_missing_file_is_empty(tmp_path):
    # Sin caplets.yml, solo integrados.
    assert set(list_caplets(tmp_path)) == set(BUILTIN_CAPLETS)


@pytest.mark.parametrize("name", list(BUILTIN_CAPLETS))
def test_builtin_eval_strings_nonempty(name):
    assert BUILTIN_CAPLETS[name].eval_string().strip()
