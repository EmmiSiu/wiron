#!/usr/bin/env bash
#
# install.sh — Instalador de WIRON para Kali/Debian.
#
# Instala dependencias del sistema (herramientas 802.11), prepara un entorno
# virtual de Python, instala WIRON y clona herramientas basadas en scripts
# (airgeddon). Diseñado para ser idempotente: re-ejecutarlo es seguro.
#
# Uso:
#   sudo ./install.sh                 # instalación completa interactiva
#   sudo WIRON_ASSUME_YES=1 ./install.sh   # sin preguntas (CI / Docker)
#   ./install.sh --no-apt             # omitir apt (solo entorno Python)
#
set -euo pipefail

# --------------------------------------------------------------------------- #
#  Presentación
# --------------------------------------------------------------------------- #
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSUME_YES="${WIRON_ASSUME_YES:-0}"
DO_APT=1

for arg in "$@"; do
  case "$arg" in
    --no-apt) DO_APT=0 ;;
    --yes|-y) ASSUME_YES=1 ;;
    *) echo "Argumento desconocido: $arg" >&2; exit 2 ;;
  esac
done

if [ -t 1 ]; then
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_RST=$'\e[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_RST=""
fi

log()  { echo "${C_GRN}[WIRON]${C_RST} $*"; }
warn() { echo "${C_YEL}[WIRON]${C_RST} $*" >&2; }
err()  { echo "${C_RED}[WIRON]${C_RST} $*" >&2; }

cat <<'BANNER'
============================================================================
  WIRON — Instalador
  SOLO PARA AUDITORIAS AUTORIZADAS. El uso contra redes de terceros sin
  permiso explicito es ILEGAL y es tu responsabilidad.
============================================================================
BANNER

if [ "$ASSUME_YES" != "1" ]; then
  read -r -p "Escribe ACEPTO para confirmar que harás un uso autorizado: " reply
  if [ "$reply" != "ACEPTO" ]; then
    err "Instalación cancelada."
    exit 1
  fi
fi

# --------------------------------------------------------------------------- #
#  Dependencias del sistema (apt)
# --------------------------------------------------------------------------- #
APT_PACKAGES=(
  # Base
  python3 python3-pip python3-venv git
  pciutils usbutils iw wireless-tools net-tools rfkill macchanger
  # Suite de auditoría 802.11
  aircrack-ng hcxdumptool hcxtools hashcat
  reaver bully pixiewps wifite mdk4 hostapd
  bettercap kismet
)

install_apt() {
  if [ "$(id -u)" -ne 0 ]; then
    err "Se requieren privilegios de root para instalar paquetes (usa sudo) o pasa --no-apt."
    exit 1
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    err "apt-get no encontrado. Este instalador soporta Kali/Debian/Ubuntu."
    exit 1
  fi
  log "Actualizando índices de apt…"
  apt-get update -y
  log "Instalando paquetes del sistema…"
  # Instala lo que exista; no aborta si algún paquete no está en el repo.
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    "${APT_PACKAGES[@]}" || warn "Algunos paquetes no se pudieron instalar; continúa."
}

if [ "$DO_APT" -eq 1 ]; then
  install_apt
else
  warn "Omitiendo instalación de paquetes del sistema (--no-apt)."
fi

# --------------------------------------------------------------------------- #
#  Entorno Python + WIRON
# --------------------------------------------------------------------------- #
VENV_DIR="${SCRIPT_DIR}/.venv"
log "Creando entorno virtual en ${VENV_DIR}…"
python3 -m venv "$VENV_DIR"
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
python -m pip install --upgrade pip
log "Instalando WIRON (modo editable)…"
pip install -e "${SCRIPT_DIR}"

# --------------------------------------------------------------------------- #
#  Herramientas basadas en scripts (airgeddon)
# --------------------------------------------------------------------------- #
TOOLS_DIR="${SCRIPT_DIR}/tools"
mkdir -p "$TOOLS_DIR"
if command -v git >/dev/null 2>&1; then
  if [ -d "${TOOLS_DIR}/airgeddon/.git" ]; then
    log "Actualizando airgeddon…"
    git -C "${TOOLS_DIR}/airgeddon" pull --ff-only || warn "No se pudo actualizar airgeddon."
  else
    log "Clonando airgeddon…"
    git clone --depth 1 https://github.com/v1s1t0r1sh3r3/airgeddon.git \
      "${TOOLS_DIR}/airgeddon" || warn "No se pudo clonar airgeddon."
  fi
fi

# --------------------------------------------------------------------------- #
#  Wordlists
# --------------------------------------------------------------------------- #
WORDLIST_DIR="${SCRIPT_DIR}/wordlists"
mkdir -p "$WORDLIST_DIR"
if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f "${WORDLIST_DIR}/rockyou.txt" ]; then
  log "Descomprimiendo rockyou.txt…"
  gunzip -c /usr/share/wordlists/rockyou.txt.gz > "${WORDLIST_DIR}/rockyou.txt" || true
elif [ -f /usr/share/wordlists/rockyou.txt ] && [ ! -e "${WORDLIST_DIR}/rockyou.txt" ]; then
  ln -s /usr/share/wordlists/rockyou.txt "${WORDLIST_DIR}/rockyou.txt" || true
fi

# --------------------------------------------------------------------------- #
#  Final
# --------------------------------------------------------------------------- #
log "Instalación completada."
echo
echo "  Activa el entorno:   source ${VENV_DIR}/bin/activate"
echo "  Ejecuta WIRON:       wiron            (TUI)"
echo "                       wiron interfaces (listar)"
echo "                       wiron tools      (estado de herramientas)"
echo
warn "Recuerda: usa WIRON solo sobre redes propias o con autorización explícita."
