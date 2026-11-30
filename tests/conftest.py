"""Fixtures y datos de muestra para la suite de WIRON.

Las salidas de ``iw`` reproducen el formato real de la herramienta para que el
parseo se pruebe contra entradas representativas sin necesitar hardware.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from wiron.core.testing import FakeRunner

IW_DEV = """\
phy#1
\tInterface wlan1
\t\tifindex 4
\t\twdev 0x100000001
\t\taddr 00:c0:ca:11:22:33
\t\ttype managed
\t\tchannel 36 (5180 MHz), width: 80 MHz
phy#0
\tInterface wlan0
\t\tifindex 3
\t\twdev 0x1
\t\taddr 12:34:56:78:9a:bc
\t\ttype managed
"""

IW_PHY0 = """\
Wiphy phy0
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * monitor
\t\t * mesh point
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412 MHz [1] (20.0 dBm)
\t\t\t* 2437 MHz [6] (20.0 dBm)
\t\t\t* 2462 MHz [11] (20.0 dBm)
\t\t\t* 2472 MHz [13] (20.0 dBm) (disabled)
"""

IW_PHY1 = """\
Wiphy phy1
\tSupported interface modes:
\t\t * managed
\t\t * monitor
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180 MHz [36] (23.0 dBm)
\t\t\t* 5200 MHz [40] (23.0 dBm)
\t\t\t* 5240 MHz [48] (23.0 dBm)
"""

# wlan0 en modo monitor (para pruebas de current_mode).
IW_INFO_MONITOR = """\
Interface wlan0
\tifindex 3
\ttype monitor
"""

IW_INFO_MANAGED = """\
Interface wlan0
\tifindex 3
\ttype managed
"""


@pytest.fixture
def iw_runner() -> FakeRunner:
    """FakeRunner que responde a ``iw dev`` y ``iw phy <phy> info``."""
    runner = FakeRunner()
    runner.add(["iw", "dev"], IW_DEV)
    runner.add(["iw", "phy", "phy0", "info"], IW_PHY0)
    runner.add(["iw", "phy", "phy1", "info"], IW_PHY1)
    return runner


@pytest.fixture
def fake_sysfs(tmp_path: Path) -> Path:
    """Crea un árbol /sys mínimo con wlan0 (USB, driver ath9k_htc) y wlan1."""
    root = tmp_path / "sys"
    net = root / "class" / "net"

    # --- wlan0: adaptador USB con driver ath9k_htc ---
    usb_dev = root / "devices" / "pci0000:00" / "usb1" / "1-1"
    usb_dev.mkdir(parents=True)
    driver_dir = root / "bus" / "usb" / "drivers" / "ath9k_htc"
    driver_dir.mkdir(parents=True)
    (usb_dev / "driver").symlink_to(driver_dir, target_is_directory=True)

    w0 = net / "wlan0"
    w0.mkdir(parents=True)
    (w0 / "device").symlink_to(usb_dev, target_is_directory=True)
    (w0 / "address").write_text("12:34:56:78:9a:bc\n")
    (w0 / "operstate").write_text("up\n")

    # --- wlan1: interna (sin bus usb), sin driver resoluble ---
    w1 = net / "wlan1"
    w1.mkdir(parents=True)
    (w1 / "address").write_text("00:c0:ca:11:22:33\n")
    (w1 / "operstate").write_text("down\n")

    return root
