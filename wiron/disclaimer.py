"""Textos legales y de advertencia de WIRON.

El disclaimer se muestra en varios puntos del sistema (arranque de la CLI,
cabecera de la TUI, README y antes de cualquier acción intrusiva) para dejar
inequívocamente claro que WIRON es solo para auditorías autorizadas.
"""

from __future__ import annotations

SHORT_BANNER = (
    "WIRON — SOLO PARA AUDITORÍAS AUTORIZADAS. "
    "Usarlo contra redes de terceros sin permiso explícito es ILEGAL."
)

DISCLAIMER_ES = """\
╔══════════════════════════════════════════════════════════════════════════╗
║                         WIRON · AVISO LEGAL                               ║
╠══════════════════════════════════════════════════════════════════════════╣
║ WIRON es una herramienta de auditoría de seguridad WiFi destinada         ║
║ EXCLUSIVAMENTE a:                                                         ║
║                                                                          ║
║   • Redes de tu propiedad.                                               ║
║   • Redes para las que cuentas con AUTORIZACIÓN EXPLÍCITA y POR ESCRITO. ║
║   • Entornos de laboratorio y práctica controlados.                     ║
║                                                                          ║
║ El uso de estas técnicas contra redes de terceros sin consentimiento    ║
║ es ILEGAL en la mayoría de jurisdicciones y puede constituir un delito. ║
║                                                                          ║
║ La responsabilidad del uso de esta herramienta recae ÚNICA y            ║
║ EXCLUSIVAMENTE sobre la persona que la ejecuta. Los autores y           ║
║ colaboradores de WIRON NO se hacen responsables del mal uso ni de los   ║
║ daños derivados.                                                        ║
║                                                                          ║
║ Al continuar, declaras que tienes autorización para auditar los         ║
║ objetivos sobre los que vas a actuar.                                    ║
╚══════════════════════════════════════════════════════════════════════════╝
"""


def render_disclaimer() -> str:
    """Devuelve el texto completo del disclaimer (para CLI/logs)."""
    return DISCLAIMER_ES
