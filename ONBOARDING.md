# WIRON — Onboarding / handoff de sesión

Documento de continuación para retomar el trabajo en una sesión nueva. Resume el
estado, las convenciones y lo que falta. Fuentes de verdad en el repo:
[`TASKS.md`](TASKS.md) (plan por sprints), [`README.md`](README.md) y
[`docs/ENTORNO.md`](docs/ENTORNO.md) (montar el entorno real).

> ⚠️ WIRON es solo para auditorías sobre redes propias o con autorización
> explícita. Todo ataque está detrás de `WIRON_I_HAVE_AUTHORIZATION=yes` y de un
> `scope.yml` de objetivos autorizados.

## Qué es
Framework modular de auditoría WiFi (802.11) en Python 3.11+. **Orquesta** (no
reimplementa) herramientas de Kali (aircrack-ng, wifite, hcxdumptool/hcxtools,
hashcat, reaver/bully/pixiewps, bettercap, kismet, macchanger…) desde una CLI y
una TUI (Textual), con el núcleo desacoplado de la UI y testeable sin hardware.

## Estado actual (todo en `main`)
- **13 PRs fusionados** (historial lineal). Sprints 0–3 y 5–7 completos; faltan
  solo la ejecución en hardware (Sprint 4) y el afinado final de `install.sh`
  (Sprint 6), que dependen de una corrida real del operador.
- **190 tests** en verde, `ruff` y `mypy` sin incidencias.
- CLI con subcomandos: `doctor, interfaces, tools, monitor, macchanger, scan,
  inject-test, wps-scan, wps, wordlists, profiles, caplets, bettercap, kismet,
  capture, convert, report-summary, crack, pmkid, quickstart, tui` (+ flags
  globales `--dry-run`, `--no-banner`).

## Arquitectura (resumen)
- `wiron/core/` — `shell.py` (runner seguro: sin `shell=True`, allowlist,
  timeout, `run_timed` SIGTERM→SIGKILL), `interfaces.py`, `capabilities.py`,
  `monitor.py`, `selector.py`, `injection.py`, `preflight.py` (doctor),
  `validators.py`, `wordlists.py`, `models.py`, `testing.py` (FakeRunner).
- `wiron/modules/` — wrappers: `aircrack`, `hcxdumptool`, `hcxtools`, `hashcat`,
  `macchanger`, `bettercap`, `kismet`; `catalog.py` (fuente única de herramientas).
- `wiron/` — `services.py` (fachada que usa la UI), `quickstart.py` (flujo
  guiado), `profiles.py`, `reporting.py`, `authorization.py`, `disclaimer.py`,
  `config.py`, `cli.py`, `tui/` (Textual + pantalla de ataque).
- Tests en `tests/` (todo con `FakeRunner`, sin radio).

## Cómo desarrollar/probar (host Windows SIN Python; usa Docker)
```bash
# Suite rápida (python slim). Desde Git Bash:
MSYS_NO_PATHCONV=1 docker run --rm -v "C:\\Users\\emili\\programming\\wiron:/app" \
  -w /app python:3.12-slim bash -c "pip install -q -e '.[dev]' && pytest -q && ruff check . && mypy wiron"
# Integración/smoke en Kali:
make docker-build && make docker-test && make docker-smoke
```

## Convenciones (acordadas con el usuario)
- **Una rama por feature + PR a `main`**; fusionar con `gh pr merge --rebase --delete-branch`.
- **Sin `Co-Authored-By: Claude`** en commits; **PRs factuales, sin "AI slop"**.
- Principios: código rápido, escalable, mantenible y seguro. En pruebas medir
  **funcionalidad, seguridad y rapidez**.
- Memoria con **engram** (nota: en esta sesión `mem_save` quedó bloqueado por un
  hook que modifica la llamada; si persiste, desactivar ese hook o salir de auto).
- Entorno: Windows sin Python, Docker no pasa WiFi → radio real en Kali
  nativo o VM con USB passthrough. Bind-mount desde Git Bash: `MSYS_NO_PATHCONV=1`.

## Lo que FALTA (orden)
1. **Sprint 4 — prueba real (operador).** No automatizable sin el adaptador
   físico. Ejecutar en Kali/VM:
   ```bash
   cp scope.example.yml scope.yml && export WIRON_I_HAVE_AUTHORIZATION=yes
   sudo wiron --dry-run quickstart   # previsualizar
   sudo wiron quickstart             # doctor→monitor→inject→pmkid→reporte
   ```
   Validar: handshake/PMKID capturado, CSV/pcapng, reporte MD/JSON.
2. **Sprint 6 — afinar `install.sh`** con lo que surja de (1): paquetes/drivers.
3. ✅ **Ideas abiertas (Sprint 7, cerradas):** pista de inyección por driver
   (PR #12), caplets de bettercap con nombre (PR #13), reportes agregados por
   engagement (PR #14) y ataque WPS con reaver (`wiron wps`).
4. Ideas nuevas: ✅ WPS en el reporte (`wiron wps --report`: PIN/PSK en MD/JSON y
   la PSK como credencial, que fluye a `report-summary`). Pendientes: WPS dentro
   del `quickstart`; wrapper de `bully`/`pixiewps` como alternativas; captura de
   handshake WPA por deauth dirigido (además del PMKID).

## Decisión ética registrada
`mdk4` figura en el catálogo pero **no** se expone su modo masivo/amok (deauth
indiscriminado = DoS/targeting masivo). El deauth disponible es siempre dirigido
a un BSSID dentro del `scope`.
