"""Tests de la gestión de wordlists."""

from __future__ import annotations

import pytest

from wiron.config import Config
from wiron.core.wordlists import list_wordlists, resolve_wordlist


@pytest.fixture
def config(tmp_path) -> Config:
    cfg = Config(home=tmp_path)
    cfg.ensure_dirs()
    (cfg.wordlists_dir / "mini.txt").write_text("1234\npassword\n")
    (cfg.wordlists_dir / "ignore.bin").write_text("x")
    return cfg


def test_list_wordlists_finds_txt(config: Config):
    wls = list_wordlists(config)
    names = {p.name for p in wls}
    assert "mini.txt" in names
    assert "ignore.bin" not in names  # extensión no reconocida


def test_resolve_by_name(config: Config):
    path = resolve_wordlist("mini.txt", config)
    assert path.name == "mini.txt"


def test_resolve_by_absolute_path(config: Config, tmp_path):
    custom = tmp_path / "custom.txt"
    custom.write_text("a")
    assert resolve_wordlist(str(custom), config) == custom


def test_resolve_missing_raises(config: Config):
    with pytest.raises(FileNotFoundError):
        resolve_wordlist("no-existe.txt", config)
