"""Tests del wrapper de hashcat."""

from __future__ import annotations

from wiron.core.testing import FakeRunner
from wiron.modules.hashcat import Hashcat, _format_mac, parse_hashcat_show

# Línea representativa de `hashcat -m 22000 ... --show`:
# WPA*01*<pmkid>*<mac_ap>*<mac_sta>*<essid_hex>  →  essid 5749524f4e = "WIRON"
SHOW_LINE = "WPA*01*abc123*aabbccddeeff*112233445566*5749524f4e:miclave123"


def test_build_crack_argv():
    argv = Hashcat.build_crack_argv("h.22000", "rockyou.txt")
    assert argv == ["hashcat", "-m", "22000", "-a", "0", "h.22000", "rockyou.txt"]


def test_build_show_argv():
    argv = Hashcat.build_show_argv("h.22000")
    assert argv == ["hashcat", "-m", "22000", "h.22000", "--show"]


def test_format_mac():
    assert _format_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert _format_mac("zz") is None


def test_parse_hashcat_show():
    creds = parse_hashcat_show(SHOW_LINE + "\n")
    assert len(creds) == 1
    assert creds[0].password == "miclave123"
    assert creds[0].bssid == "aa:bb:cc:dd:ee:ff"
    assert creds[0].ssid == "WIRON"


def test_parse_hashcat_show_ignores_blank():
    assert parse_hashcat_show("\n   \nno-colon-line\n") == []


def test_crack_reads_cracked_from_potfile():
    runner = FakeRunner().add(["--show"], SHOW_LINE)
    hc = Hashcat(runner=runner)
    creds = hc.crack("h.22000", "rockyou.txt", timeout=1)
    assert len(creds) == 1 and creds[0].password == "miclave123"
    # Debe haber lanzado tanto el crack como el --show.
    assert any("--show" in c for c in runner.calls)
    assert any("-a" in c for c in runner.calls)
