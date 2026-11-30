"""Wrapper de hashcat (cracking acelerado por GPU, modo 22000 para WPA).

Trabaja sobre ficheros en formato 22000 producidos por hcxpcapngtool. El
resultado se lee del *potfile* de hashcat mediante ``--show``, que es puro y
testeable por separado de la ejecución.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from wiron.modules.base import ToolWrapper

logger = logging.getLogger(__name__)

MODE_WPA_22000 = 22000


@dataclass(slots=True, frozen=True)
class CrackResult:
    """Credencial recuperada de un hash 22000."""

    password: str
    bssid: str | None = None
    ssid: str | None = None


def _format_mac(hexmac: str) -> str | None:
    h = hexmac.strip().lower()
    if len(h) != 12 or not all(c in "0123456789abcdef" for c in h):
        return None
    return ":".join(h[i : i + 2] for i in range(0, 12, 2))


def parse_hashcat_show(text: str) -> list[CrackResult]:
    """Parsea la salida de ``hashcat -m 22000 ... --show`` en credenciales.

    Cada línea es ``<hashline>:<password>`` donde ``hashline`` usa ``*`` como
    separador: ``WPA*01*PMKID*MAC_AP*MAC_STA*ESSID_hex*...``.
    """
    results: list[CrackResult] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or ":" not in line:
            continue
        hashline, password = line.rsplit(":", 1)
        fields = hashline.split("*")
        bssid = ssid = None
        if len(fields) >= 6:
            bssid = _format_mac(fields[3])
            try:
                ssid = bytes.fromhex(fields[5]).decode("utf-8", "replace")
            except ValueError:
                ssid = None
        results.append(CrackResult(password=password, bssid=bssid, ssid=ssid))
    return results


class Hashcat(ToolWrapper):
    """Orquesta hashcat en modo WPA 22000."""

    binary = "hashcat"
    apt_package = "hashcat"
    version_flag = "--version"

    @staticmethod
    def build_crack_argv(
        hashfile: str,
        wordlist: str,
        *,
        mode: int = MODE_WPA_22000,
        extra: list[str] | None = None,
    ) -> list[str]:
        """Construye la invocación de cracking por diccionario (ataque -a 0)."""
        argv = ["hashcat", "-m", str(int(mode)), "-a", "0", hashfile, wordlist]
        if extra:
            argv += extra
        return argv

    @staticmethod
    def build_show_argv(hashfile: str, *, mode: int = MODE_WPA_22000) -> list[str]:
        """Construye la invocación para releer resultados del potfile."""
        return ["hashcat", "-m", str(int(mode)), hashfile, "--show"]

    def show(self, hashfile: str, *, mode: int = MODE_WPA_22000) -> list[CrackResult]:
        """Devuelve las credenciales ya crackeadas registradas en el potfile."""
        self.require()
        res = self._runner.run(self.build_show_argv(hashfile, mode=mode), timeout=60)
        return parse_hashcat_show(res.stdout)

    def crack(
        self,
        hashfile: str,
        wordlist: str,
        *,
        mode: int = MODE_WPA_22000,
        timeout: float = 3600.0,
    ) -> list[CrackResult]:
        """Ejecuta el cracking y devuelve las credenciales recuperadas.

        hashcat puede terminar con código distinto de cero al agotar el
        diccionario sin éxito; eso no es un error, por lo que no se fuerza
        ``check``. Los resultados se leen del potfile con :meth:`show`.
        """
        self.require()
        argv = self.build_crack_argv(hashfile, wordlist, mode=mode)
        logger.info("Lanzando hashcat (modo %d) sobre %s", mode, hashfile)
        self._runner.run(argv, timeout=timeout, check=False)
        return self.show(hashfile, mode=mode)
