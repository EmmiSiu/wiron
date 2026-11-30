# WIRON — Guía de entorno y despliegue

Cómo pasar de un host Windows (sin acceso a radio) a un Linux donde WIRON pueda
operar sobre el adaptador WiFi real. WIRON necesita Linux con `nl80211`/
`mac80211`, modo monitor e inyección; **Docker en Windows no expone el WiFi** al
contenedor (solo sirve para desarrollo y tests).

> ⚠️ Recuerda: WIRON es solo para auditorías sobre redes propias o con
> autorización explícita. Prepara también tu `scope.yml`.

---

## 1. Elige el entorno

| Opción | Monitor/inyección | Esfuerzo | Recomendado para |
|---|---|---|---|
| **Kali nativo** (dual-boot / equipo dedicado) | ✅ El mejor | Medio | Uso serio y recurrente |
| **VM Linux + USB passthrough** | ✅ (adaptador **USB**) | Bajo-medio | Trabajar desde esta laptop Windows |
| **Raspberry Pi / laptop vieja con Kali** | ✅ | Medio | Equipo portátil dedicado |
| WSL2 + usbipd | ❌ Casi nunca | Alto | No recomendado (ver §4) |

El WiFi **interno** de la laptop rara vez sirve (inyección poco fiable y no se
puede pasar a una VM). Lo habitual aquí: **adaptador USB + VM o Kali nativo**.

---

## 2. VM Linux + USB passthrough (recomendado desde Windows)

La idea: instalar Kali/Debian en una VM y **pasar el adaptador USB** al Linux
invitado, de modo que el host Windows deja de verlo y el invitado lo controla.

### 2.1 VirtualBox
1. Instala VirtualBox + **Extension Pack** (habilita USB 2.0/3.0).
2. Crea una VM con Kali Linux (ISO oficial) y asígnale ≥2 vCPU y ≥4 GB RAM.
3. VM apagada → *Configuración → USB* → activa el controlador **USB 3.0 (xHCI)**.
4. Conecta el adaptador USB a la laptop.
5. Añade un **filtro de dispositivo USB** con el adaptador (botón "+").
6. Arranca la VM. En Kali:
   ```bash
   lsusb      # debe aparecer tu adaptador
   iw dev     # debe aparecer wlanN
   ```
7. Si no aparece: VM corriendo → menú *Dispositivos → USB →* marca el adaptador.

### 2.2 VMware Workstation/Player
1. VM apagada → *Settings → USB Controller* → USB 3.1, "Show all USB input devices".
2. Arranca la VM, conecta el adaptador: VMware pregunta a quién conectarlo →
   elige la VM (o *VM → Removable Devices → [adaptador] → Connect*).
3. Verifica con `lsusb` / `iw dev`.

> Tras el passthrough, el adaptador desaparece de Windows: es lo esperado.

---

## 3. Kali nativo (dual-boot o equipo dedicado)

1. Graba la ISO de Kali en un USB (p. ej. con Rufus/balenaEtcher) o instala en
   un equipo dedicado.
2. Arranca Kali; conecta el adaptador USB.
3. Procede directamente con la instalación de WIRON (§5). Sin passthrough ni
   drivers de VM: es el camino con menos fricción.

---

## 4. WSL2 (no recomendado)

WSL2 usa un kernel propio sin los drivers `mac80211` de la mayoría de
adaptadores, y aunque `usbipd-win` permite *adjuntar* un USB al WSL, el modo
monitor casi nunca funciona (requeriría recompilar kernel y drivers). Úsalo solo
para desarrollo/tests (sin radio), no para auditar.

---

## 5. Instalación de WIRON (en el Linux ya con el adaptador)

```bash
git clone https://github.com/EmmiSiu/wiron.git && cd wiron
sudo ./install.sh                 # suite 802.11 + venv + WIRON + airgeddon
source .venv/bin/activate
sudo wiron doctor                 # preflight: debe salir todo en verde
```

`wiron doctor` te dirá exactamente qué falta (root, `iw`, `rfkill`, procesos
interferentes, herramientas, wordlists, versión de hcxdumptool).

---

## 6. Hardware y drivers

### Chipsets recomendados
| Chipset | Driver | Bandas | Notas |
|---|---|---|---|
| Atheros AR9271 | `ath9k_htc` | 2.4 | El más "enchufar y listo" |
| Ralink RT3070/5572 | `rt2800usb` | 2.4(/5) | Amplio soporte |
| Realtek RTL8812AU | `rtl8812au`/`88XXAU` | 2.4/5 | Doble banda; **requiere DKMS** |
| MediaTek MT7612U | `mt76x2u` | 2.4/5 | Buen soporte moderno |

### Drivers fuera del kernel (Realtek 88XXAU)
```bash
sudo apt update
sudo apt install realtek-rtl88xxau-dkms
# reconecta el adaptador; luego:
iw dev        # debe aparecer wlanN
```

---

## 7. Problemas comunes

| Síntoma | Causa probable | Solución |
|---|---|---|
| `iw dev` no lista el adaptador | USB no pasado a la VM / driver sin cargar | Revisa passthrough (§2) o instala el DKMS (§6) |
| Monitor falla, señal "bloqueada" | `rfkill` soft-block | `sudo rfkill unblock wifi` |
| La conexión del host se cae al poner monitor | NetworkManager interfiere | `sudo wiron monitor start wlanN --kill` |
| Inyección "NOT working" | Driver/chipset no apto o firmware | Prueba otro adaptador de la tabla (§6) |
| Captura PMKID vacía | Opciones de hcxdumptool por versión | `wiron doctor` muestra la versión/flag detectados |

---

## 8. Siguiente paso

Con `wiron doctor` en verde y el adaptador en modo monitor, sigue el
**Sprint 4** de [`../TASKS.md`](../TASKS.md): primera prueba real (inyección,
escaneo y PMKID contra tu red de laboratorio) con reporte.
