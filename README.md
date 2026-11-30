# WIRON

**Framework modular de auditoría WiFi (802.11) para pruebas de seguridad autorizadas.**

WIRON detecta adaptadores WiFi, los gestiona en modo monitor de forma robusta,
selecciona la mejor interfaz disponible y **orquesta** —sin reimplementar— las
herramientas open source estándar de auditoría inalámbrica (suite aircrack-ng,
wifite2, hcxdumptool/hcxtools, reaver/bully/pixiewps, hashcat, bettercap,
kismet, mdk4, airgeddon, etc.) desde una interfaz unificada.

---

## ⚠️ Aviso legal (léelo)

> **WIRON es EXCLUSIVAMENTE para auditorías autorizadas.**
>
> Úsalo únicamente sobre:
> - Redes de **tu propiedad**.
> - Redes para las que tengas **autorización explícita y por escrito**.
> - Entornos de **laboratorio** controlados.
>
> Interceptar tráfico, capturar handshakes o lanzar deauth contra redes de
> terceros **sin consentimiento es ilegal** en la mayoría de jurisdicciones y
> puede constituir un delito. La responsabilidad del uso recae **única y
> exclusivamente** sobre quien ejecuta la herramienta. Los autores no se hacen
> responsables del mal uso.

WIRON incorpora salvaguardas para forzar un uso consciente (ver
[Autorización y alcance](#autorización-y-alcance-del-engagement)), pero **ninguna
herramienta puede impedir técnicamente el mal uso**: la ética y la legalidad son
responsabilidad del operador.

---

## Características

- **Detección automática** de adaptadores WiFi (USB e internos) vía `iw`, sysfs
  y `lsusb`, con identificación de driver/chipset.
- **Gestión robusta de modo monitor** con dos métodos (`iw` nativo —conserva el
  nombre— y `airmon-ng` como fallback), verificación real del estado y
  **restauración a modo managed**.
- **Lectura de capacidades** por interfaz: modos soportados, bandas (2.4/5/6
  GHz), canales y potencia máxima.
- **Selección de la mejor interfaz** mediante puntuación transparente (soporte
  de monitor, reputación de inyección del driver, 5/6 GHz, USB, nº de canales).
- **TUI moderna** (Textual) con tabla de interfaces, log en vivo y acciones; más
  una **CLI** no interactiva para scripting/CI.
- **Wrappers modulares** de herramientas externas (catálogo central extensible).
- **Escaneo** de redes y parseo de resultados (CSV de airodump-ng).
- **Captura de handshake/PMKID**, **ataques WPS** y **cracking offline** a través
  de las herramientas integradas (deauth y ataques **bloqueados** fuera del
  alcance autorizado).
- **Logging y trazabilidad** del engagement; salida a fichero rotativo.
- **Diseño testeable**: toda la lógica está cubierta por tests que corren sin
  hardware (la ejecución de comandos está tras una abstracción inyectable).

---

## Requisitos de hardware

- **SO**: Kali Linux (recomendado) u otra Debian/Ubuntu con las herramientas
  802.11 instaladas. Linux con kernel y drivers `nl80211`/`mac80211`.
- **Adaptador WiFi con soporte de modo monitor e inyección.** El WiFi integrado
  de muchos portátiles **no** sirve.
- Privilegios de **root** para cambiar el modo de la interfaz y capturar.

> **Nota sobre virtualización/Docker:** el modo monitor requiere acceso directo
> a la radio. Docker Desktop en Windows/macOS **no** expone adaptadores WiFi al
> contenedor, por lo que la radio real se prueba en **Kali nativo** (o en una VM
> Linux con el adaptador USB en passthrough). La imagen Docker de este repo es
> para **desarrollo, tests e integración**, no para auditar.

### Adaptadores recomendados

Chipsets con buena reputación de monitor/inyección en auditoría:

| Chipset           | Driver        | Bandas      | Notas                                  |
|-------------------|---------------|-------------|----------------------------------------|
| Atheros AR9271    | `ath9k_htc`   | 2.4 GHz     | Muy fiable, soporte nativo en kernel.  |
| Ralink RT3070/5572| `rt2800usb`   | 2.4 (/5)    | Clásico, amplio soporte.               |
| Realtek RTL8812AU | `rtl8812au`*  | 2.4/5 GHz   | Doble banda; requiere DKMS.            |
| MediaTek MT7612U  | `mt76x2u`     | 2.4/5 GHz   | Buen soporte moderno en kernel.        |

\* Drivers fuera del árbol del kernel (p. ej. `rtl8812au`) suelen instalarse vía
DKMS. En Kali: `sudo apt install realtek-rtl88xxau-dkms`.

---

## Instalación

> ¿En Windows? Consulta **[docs/ENTORNO.md](docs/ENTORNO.md)** para montar el
> entorno (Kali nativo o VM con USB passthrough) antes de instalar.

### Kali/Debian (uso real)

```bash
git clone https://github.com/EmmiSiu/wiron.git
cd wiron
sudo ./install.sh
```

`install.sh` instala las dependencias del sistema (suite 802.11), crea un
entorno virtual, instala WIRON y clona airgeddon en `tools/`. Es idempotente.

Luego:

```bash
source .venv/bin/activate
wiron            # TUI
```

### Desarrollo / tests (multiplataforma, con Docker)

No necesitas Python en el host; todo corre dentro de una imagen Kali:

```bash
make docker-build     # construye la imagen de desarrollo
make docker-test      # ejecuta la suite de tests
make docker-smoke     # smoke-test de la CLI
```

---

## Uso

### TUI (por defecto)

```bash
wiron
```

| Tecla | Acción                                      |
|-------|---------------------------------------------|
| `r`   | Detectar/refrescar interfaces               |
| `m`   | Activar/desactivar monitor en la fila       |
| `s`   | Escanear redes (interfaz en monitor)        |
| `i`   | Probar inyección (`aireplay-ng --test`)     |
| `a`   | Abrir pantalla de ataques (objetivos+scope) |
| `t`   | Estado de herramientas integradas           |
| `R`   | Generar reporte de la sesión (MD/JSON)      |
| `q`   | Salir                                       |

En la **pantalla de ataques** (`a`): `s` escanea y marca qué redes están dentro
del alcance autorizado (✓/✗); `p` lanza el pipeline PMKID y `d` un deauth
controlado, ambos **solo** contra objetivos dentro del `scope`; `Esc` vuelve.

### CLI (no interactiva)

```bash
sudo wiron quickstart            # flujo guiado 0→handshake (lo más fácil para empezar)
sudo wiron --dry-run quickstart  # …previsualizando cada comando antes de ejecutarlo
sudo wiron doctor                # preflight: root, iw, rfkill, herramientas…
wiron interfaces                 # listar interfaces y capacidades
wiron tools                      # qué herramientas están instaladas
wiron --dry-run monitor start wlan0   # previsualizar comandos sin ejecutarlos
sudo wiron monitor start wlan0   # activar modo monitor (método iw)
sudo wiron monitor start wlan0 --method airmon-ng --kill
sudo wiron monitor stop wlan0    # restaurar managed
sudo wiron macchanger wlan0 --random      # MAC aleatoria (o --mac / --permanent / --show)
sudo wiron scan wlan0mon --duration 30 --channel 6

# Pipeline PMKID → 22000 → crack
wiron wordlists                          # listar diccionarios disponibles
export WIRON_I_HAVE_AUTHORIZATION=yes    # requerido para capturar
sudo wiron capture wlan0mon --duration 60 --channel 6   # captura .pcapng
wiron convert captures/capture_*.pcapng                 # → .22000
wiron crack captures/capture_*.22000 rockyou.txt        # hashcat -m 22000
# o todo el pipeline de una vez:
sudo wiron pmkid wlan0mon rockyou.txt --duration 60

# Descubrir APs con WPS habilitado (observación, sin atacar)
sudo wiron wps-scan wlan0mon --channel 6

# Ataque WPS (Pixie Dust) a un BSSID AUTORIZADO dentro del scope
export WIRON_I_HAVE_AUTHORIZATION=yes
sudo wiron wps wlan0mon AA:BB:CC:DD:EE:FF --channel 6 --report   # PIN/PSK + reporte MD/JSON

# Prueba real de inyección y reportes
sudo wiron inject-test wlan0mon          # aireplay-ng --test
sudo wiron scan wlan0mon --report        # escanea y escribe reporte MD/JSON
sudo wiron pmkid wlan0mon rockyou.txt --report
wiron report-summary                     # consolida todos los reportes del engagement

# Reconocimiento y perfiles
wiron caplets                            # caplets de bettercap con nombre
sudo wiron bettercap wlan0mon --caplet wifi-recon   # recon 802.11 (observación)
sudo wiron bettercap wlan0mon            # bettercap "pelado" (interactivo)
sudo wiron kismet wlan1                  # lanza kismet (interactivo)
wiron profiles                           # perfiles de ataque disponibles
sudo wiron quickstart --profile pmkid-quick
```

> **Nota ética sobre `mdk4`:** figura en el catálogo pero WIRON **no** expone su
> modo masivo/amok (deauth indiscriminado), que constituye un DoS/targeting
> masivo fuera del alcance de una auditoría autorizada. El deauth disponible es
> siempre dirigido a un BSSID dentro del `scope`.

### Autorización y alcance del engagement

Las acciones intrusivas (p. ej. **deauth** para forzar un handshake) exigen dos
cosas:

1. **Declaración de autorización** mediante variable de entorno:
   ```bash
   export WIRON_I_HAVE_AUTHORIZATION=yes
   ```
2. **Alcance (opcional pero recomendado):** copia `scope.example.yml` a
   `scope.yml` y declara los BSSID/SSID que tienes permiso de auditar. Si el
   alcance está definido, cualquier objetivo fuera de él se **bloquea**.
   `scope.yml` está en `.gitignore` y no se versiona.

---

## Estructura del proyecto

```
wiron/
├── wiron/                  # paquete Python
│   ├── core/               # ejecución segura, detección, monitor, selector
│   │   ├── shell.py        # runner seguro (sin shell=True, allowlist, timeout)
│   │   ├── interfaces.py   # detección (iw dev + iw phy + sysfs)
│   │   ├── capabilities.py # parseo de iw phy (modos, bandas, canales)
│   │   ├── monitor.py      # activar/desactivar/restaurar modo monitor
│   │   ├── selector.py     # puntuación y selección de interfaz
│   │   ├── validators.py   # validación de interfaz/BSSID/canal
│   │   └── models.py       # dataclasses del dominio
│   ├── modules/            # wrappers de herramientas externas
│   │   ├── catalog.py      # catálogo central de herramientas integradas
│   │   ├── aircrack.py     # suite aircrack-ng (scan/deauth/crack)
│   │   └── wifite.py       # wifite2
│   ├── tui/                # interfaz Textual
│   ├── authorization.py    # salvaguardas éticas (ack + scope)
│   ├── disclaimer.py       # textos legales
│   ├── services.py         # fachada de alto nivel (usada por UI)
│   └── cli.py              # entrypoint CLI/TUI
├── tools/                  # herramientas basadas en scripts (airgeddon)
├── captures/  reports/  wordlists/   # artefactos de ejecución (no versionados)
├── tests/                  # suite pytest (sin hardware)
├── install.sh              # instalador Kali/Debian
├── Dockerfile              # imagen de desarrollo/integración (Kali)
└── pyproject.toml
```

---

## Desarrollo y pruebas

El proyecto se diseñó para ser **testeable sin hardware**: toda ejecución de
comandos pasa por una abstracción (`CommandRunner`) que en los tests se sustituye
por un doble (`FakeRunner`) alimentado con salidas reales de `iw`.

```bash
make docker-test      # pytest dentro de Kali
make docker-shell     # shell en el contenedor
# dentro del contenedor:
pytest -q             # tests
ruff check .          # lint
mypy wiron            # tipos
pytest --cov=wiron    # cobertura
```

Las pruebas miden tres dimensiones:
- **Funcionalidad**: parseo, detección, cambio de modo, selección, wrappers.
- **Seguridad**: el runner rechaza `argv` inválido, aplica allowlist y no usa
  shell; los validadores rechazan inyección; el deauth se bloquea sin
  autorización o fuera de alcance.
- **Rapidez**: el runner mide la duración de cada comando (`CommandResult.duration_s`).

---

## Herramientas integradas

Suite aircrack-ng · wifite2 · hcxdumptool + hcxtools · hashcat · reaver · bully ·
pixiewps · bettercap · kismet · mdk4 · macchanger · hostapd · airgeddon · iw.

El catálogo completo (binario, paquete apt, categoría) vive en
`wiron/modules/catalog.py` y es la fuente única de verdad; añadir una
herramienta nueva es añadir una entrada y, opcionalmente, un wrapper.

---

## Roadmap

- [x] Wrappers dedicados para hcxdumptool/hcxtools/hashcat (PMKID → 22000 → crack).
- [x] Gestión de wordlists.
- [x] Prueba real de inyección (`aireplay-ng --test`).
- [x] Generación de reportes (Markdown/JSON) del engagement.
- [x] Pantallas de ataque en la TUI (selección de objetivo dentro del scope).

---

## Licencia

Por definir. Hasta entonces, todos los derechos reservados por el autor.
