# WIRON — Plan de tareas (de 0 a probar todo)

Hoja de ruta por sprints desde el estado actual hasta ejecutar una auditoría
real con un adaptador USB conectado. Cada sprint = una rama + PR a `main`.

Leyenda: `[x]` hecho · `[~]` en curso · `[ ]` pendiente.

---

## Sprint 0 — Núcleo y features base `[x]`
Entregado en los PR #1–#4 (fusionados a `main`).
- [x] Núcleo: ejecución segura, detección de interfaces, modo monitor, selector.
- [x] Pipeline PMKID → 22000 → crack (hcxdumptool/hcxtools/hashcat) + wordlists.
- [x] Prueba de inyección (`aireplay-ng --test`) + reportes Markdown/JSON.
- [x] TUI con pantallas de ataque (objetivos dentro del `scope`).
- [x] install.sh, Dockerfile, 103 tests, ruff + mypy en verde.

## Sprint 1 — Preflight y seguridad de arranque (código) `[x]`
Objetivo: que el primer arranque falle temprano y claro, y poder previsualizar
comandos sin ejecutarlos. (PR #5)
- [x] `wiron doctor`: chequeos de root, `iw`/`ip`, interfaces, `rfkill`
      (soft-block), procesos interferentes (NetworkManager/wpa_supplicant),
      herramientas del catálogo, wordlists y versión de hcxdumptool.
- [x] `--dry-run` global: previsualiza los comandos (sobre todo monitor/deauth/
      capture) sin ejecutarlos.
- [x] Auto-detección de la versión de hcxdumptool y del flag de salida
      (`-w` ≥6.3 vs `-o` antiguas).
- [x] Tests (114 en total) + PR.

## Sprint 2 — Robustez de captura/escaneo (código) `[x]`
Objetivo: que las capturas largas terminen limpias y utilidades de apoyo. (PR #6)
- [x] Terminación limpia de procesos de larga duración (SIGTERM→SIGKILL) vía
      `run_timed`, para que airodump/hcxdumptool cierren bien el CSV/pcapng.
- [x] Wrapper de `macchanger` (aleatoria/concreta/permanente/mostrar) + CLI.
- [x] Fijar `supports_injection` en la interfaz tras `inject-test` (caché en el
      servicio; se refleja en `interfaces` y en el reporte).
- [x] Dry-run uniforme (previsualiza aunque falte la herramienta).
- [x] Tests (125 en total) + PR.

## Sprint 3 — Entorno de ejecución (docs/infra) `[x]`
Objetivo: pasar de Windows a un Linux con acceso real al adaptador.
(PR #7 · `docs/ENTORNO.md`)
- [x] Guía **Kali nativo** (dual-boot / equipo dedicado).
- [x] Guía **VM + USB passthrough** (VirtualBox/VMware) y nota sobre WSL2.
- [x] Checklist de hardware y drivers (AR9271, RTL8812AU/DKMS, MT76…).
- [x] Troubleshooting común + verificación con `wiron doctor`.
- [~] Afinar `install.sh`: pendiente de las pruebas reales (Sprint 4).

## Sprint 4 — Primera prueba en hardware real (operador) `[~]`
Objetivo: de 0 a primer handshake/PMKID contra una red PROPIA autorizada.
Requiere adaptador USB compatible y un router de pruebas propio.
**Enablement listo (PR #8): `wiron quickstart` encadena todo el flujo.**

Camino fácil (un comando, tras conectar el adaptador en Kali/VM):
```bash
cp scope.example.yml scope.yml        # tu BSSID/SSID
export WIRON_I_HAVE_AUTHORIZATION=yes
sudo wiron --dry-run quickstart       # previsualiza los comandos
sudo wiron quickstart                 # ejecuta: doctor→monitor→inject→pmkid→reporte
```
Pasos a validar en hardware (los ejecuta el operador):
- [x] Flujo guiado `wiron quickstart` construido y probado en dry-run.
- [ ] Conectar adaptador y verificar: `lsusb`, `iw dev`.
- [ ] `sudo wiron quickstart` end-to-end contra la red de laboratorio.
- [ ] Validar: handshake/PMKID capturado, CSV/pcapng, reporte MD/JSON.
- [ ] Registrar resultados y ajustar lo que haga falta.

## Sprint 5 — Más wrappers + perfiles de ataque (código) `[x]`
Objetivo: ampliar cobertura de herramientas y reutilizar configuraciones. (PR #9)
- [x] Wrapper de `bettercap` (reconocimiento/MITM, lanzamiento interactivo).
- [x] Wrapper de `kismet` (sniffer pasivo).
- [x] Perfiles de ataque (`recon`, `pmkid-quick`, `pmkid-thorough`) ampliables
      con `profiles.yml`; CLI `profiles` y `quickstart --profile`.
- [x] `mdk4`: se deja en el catálogo pero **no** se expone su modo masivo/amok
      (deauth masivo = DoS/targeting masivo, fuera del alcance ético de WIRON).
- [x] Tests (140 en total) + PR.

## Sprint 6 — Afinar install.sh `[~]`
Objetivo: incorporar lo aprendido en el hardware real. (PR #10)
Mejoras proactivas hechas; el afinado dirigido por pruebas espera al Sprint 4.
- [x] `--with-drivers`: instala DKMS opcionales (Realtek 88XXAU).
- [x] Verificación post-instalación con `wiron doctor`.
- [x] Mensajes finales apuntan a `wiron quickstart`.
- [ ] Ajustes dirigidos por lo que surja de tu ejecución real del Sprint 4.

## Sprint 7 — Pulido pre-hardware (ideas abiertas) `[x]`
Objetivo: cerrar las ideas abiertas de código que no dependen del hardware.
- [x] Pista de inyección por driver en la detección inicial (PR #12): `interfaces`
      muestra "probable" antes de testear; en CLI, TUI y reporte.
- [x] Caplets de bettercap con nombre (PR #13): `wifi-recon`/`net-recon`/`ble-recon`
      de solo observación, ampliables con `caplets.yml`; `wiron caplets`.
- [x] Reportes agregados por engagement (PR #14): `wiron report-summary` consolida
      todas las corridas (redes únicas, credenciales, capturas, rango temporal).
- [x] Ataque WPS con reaver (Pixie Dust/PIN) dirigido y autorizado: `wiron wps`,
      detrás de autorización + scope (igual que el deauth).

---

### Notas de entorno
- La laptop es Windows: WIRON no corre contra radio real ahí. El desarrollo y los
  tests usan Docker (sin radio); la radio real va en Kali nativo o VM con el USB
  en passthrough.
- Regla de trabajo: una rama por feature + PR a `main`, sin `Co-Authored-By`,
  PRs factuales. Medir funcionalidad, seguridad y rapidez.
