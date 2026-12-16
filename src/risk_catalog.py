"""Catálogo de riesgo de exposición de puertos y servicios bancarios/empresariales."""

from __future__ import annotations

import re
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "CRÍTICA": 0,
    "ALTA": 1,
    "MEDIA": 2,
    "BAJA": 3,
}

# Puntos de penalización usados al calcular el índice de riesgo por endpoint
SEVERITY_RISK_WEIGHTS: dict[str, int] = {
    "CRÍTICA": 35,
    "ALTA": 20,
    "MEDIA": 10,
    "BAJA": 2,
}

# Patrón para detectar divulgación de versión exacta o estado inseguro en banners
BANNER_VERSION_PATTERN = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9._-]+/\d+\.\d+|OpenSSH_\d|vsFTPd\s+\d|"
    r"Redis\s+\d|PostgreSQL\s+\d|MySQL\s+\d|MongoDB\s+\d|NOAUTH)",
    re.IGNORECASE,
)

PORT_RISK_CATALOG: dict[int, dict[str, Any]] = {
    21: {
        "service": "FTP",
        "severity": "CRÍTICA",
        "encrypted": False,
        "rationale": (
            "Transfiere credenciales y archivos en texto claro; vulnerable a "
            "intercepción (sniffing) y ataques de fuerza bruta."
        ),
        "remediation": (
            "Deshabilitar FTP inmediatamente y migrar a SFTP (puerto 22) o "
            "FTPS con TLS 1.3."
        ),
    },
    22: {
        "service": "SSH",
        "severity": "MEDIA",
        "encrypted": True,
        "rationale": (
            "Canal administrativo cifrado, pero expuesto puede sufrir ataques "
            "de fuerza bruta si no está restringido."
        ),
        "remediation": (
            "Restringir acceso a red de gestión/bastion host, deshabilitar "
            "login por contraseña y exigir llaves SSH + MFA."
        ),
    },
    23: {
        "service": "Telnet",
        "severity": "CRÍTICA",
        "encrypted": False,
        "rationale": (
            "Protocolo de administración obsoleto completamente en texto claro "
            "(incumple PCI-DSS y buenas prácticas básicas)."
        ),
        "remediation": (
            "Desactivar el demonio Telnet de inmediato, bloquear el puerto 23 "
            "en firewall y administrar exclusivamente por SSH."
        ),
    },
    25: {
        "service": "SMTP (Sin cifrar)",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Servicio de correo expuesto sin cifrado obligatorio; riesgo de "
            "open relay, spoofing o fuga de mensajes."
        ),
        "remediation": (
            "Exigir STARTTLS/SMTPS (465/587), autenticación y limitar acceso "
            "a relays internos autorizados."
        ),
    },
    80: {
        "service": "HTTP",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Tráfico web sin cifrado TLS; expone sesiones, tokens y datos "
            "bancarios a ataques Man-in-the-Middle (MitM)."
        ),
        "remediation": (
            "Forzar redirección permanente 301 a HTTPS, habilitar cabecera "
            "HSTS o cerrar el puerto 80 si el servicio es interno."
        ),
    },
    443: {
        "service": "HTTPS",
        "severity": "BAJA",
        "encrypted": True,
        "rationale": (
            "Puerto estándar para tráfico web y APIs cifradas mediante TLS; "
            "requiere auditar versión TLS, cifrados y certificado X.509."
        ),
        "remediation": (
            "Mantener TLS 1.2/1.3 con cifrados AEAD, renovación automatizada "
            "de certificados y cabeceras de seguridad HTTP."
        ),
    },
    445: {
        "service": "SMB",
        "severity": "CRÍTICA",
        "encrypted": False,
        "rationale": (
            "Vector frecuente de movimiento lateral y propagación de "
            "ransomware si queda expuesto entre segmentos."
        ),
        "remediation": (
            "Bloquear puerto 445 en perímetro y DMZ; exigir SMBv3 con "
            "cifrado solo en VLANs internas autorizadas."
        ),
    },
    3306: {
        "service": "MySQL",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Puerto de base de datos relacional expuesto directamente; aumenta "
            "la superficie de ataque contra datos sensibles."
        ),
        "remediation": (
            "Aislar la base de datos en subred privada sin exposición externa, "
            "exigir TLS mutuo y restringir origen por firewall."
        ),
    },
    3389: {
        "service": "RDP",
        "severity": "ALTA",
        "encrypted": True,
        "rationale": (
            "Escritorio remoto expuesto es un objetivo principal de ataques de "
            "credential stuffing y explotación remota."
        ),
        "remediation": (
            "Cerrar exposición directa, requerir VPN corporativa con MFA y "
            "habilitar Network Level Authentication (NLA)."
        ),
    },
    5432: {
        "service": "PostgreSQL",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Motor PostgreSQL accesible en red; si carece de segmentación o "
            "SSL obligatorio, compromete integridad y confidencialidad."
        ),
        "remediation": (
            "Restringir pg_hba.conf a IPs de aplicación autorizadas, forzar "
            "sslmode=verify-full y mover a subred privada."
        ),
    },
    6379: {
        "service": "Redis",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Almacén en memoria frecuentemente desplegado sin autenticación "
            "(NOAUTH) ni TLS; riesgo de lectura de sesiones o RCE."
        ),
        "remediation": (
            "Enlazar a interfaz privada/loopback, habilitar ACL/requirepass "
            "robusto, activar TLS y bloquear 6379 en firewall."
        ),
    },
    8080: {
        "service": "HTTP-Alt",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Puerto alternativo HTTP comúnmente usado por paneles internos o "
            "APIs de desarrollo sin cifrado TLS."
        ),
        "remediation": (
            "Servir detrás de un reverse proxy con HTTPS/TLS 1.3 y restringir "
            "el acceso directo al puerto de aplicación."
        ),
    },
    8443: {
        "service": "HTTPS-Alt",
        "severity": "BAJA",
        "encrypted": True,
        "rationale": (
            "Puerto alternativo HTTPS cifrado; debe mantener el mismo nivel de "
            "hardening TLS que el puerto 443."
        ),
        "remediation": (
            "Verificar TLS 1.2/1.3, certificados vigentes y limitar acceso si "
            "aloja consolas administrativas."
        ),
    },
    27017: {
        "service": "MongoDB",
        "severity": "ALTA",
        "encrypted": False,
        "rationale": (
            "Base de datos documental expuesta; históricamente blanco de "
            "extorsión y filtraciones masivas por mala configuración."
        ),
        "remediation": (
            "Deshabilitar exposición pública, activar autenticación SCRAM-SHA-"
            "256, cifrado TLS y reglas estrictas de firewall."
        ),
    },
}


def classify_port(port: int, banner: str = "") -> dict[str, Any]:
    """Clasifica un puerto TCP abierto según el catálogo de riesgo bancario."""
    entry = PORT_RISK_CATALOG.get(port)
    clean_banner = banner.strip()
    banner_leak = bool(clean_banner and BANNER_VERSION_PATTERN.search(clean_banner))

    if entry is not None:
        result = {
            "port": port,
            "service": entry["service"],
            "severity": entry["severity"],
            "encrypted": entry["encrypted"],
            "risk_weight": SEVERITY_RISK_WEIGHTS[entry["severity"]],
            "rationale": entry["rationale"],
            "remediation": entry["remediation"],
            "banner": clean_banner,
            "banner_leak": banner_leak,
        }
    else:
        result = {
            "port": port,
            "service": f"Desconocido ({port}/tcp)",
            "severity": "MEDIA",
            "encrypted": False,
            "risk_weight": SEVERITY_RISK_WEIGHTS["MEDIA"],
            "rationale": (
                "Puerto TCP abierto no catalogado en la línea base autorizada; "
                "puede indicar un servicio shadow IT o de depuración."
            ),
            "remediation": (
                "Verificar qué proceso escucha en este puerto, validar si es "
                "estrictamente necesario y cerrarlo en firewall si no aplica."
            ),
            "banner": clean_banner,
            "banner_leak": banner_leak,
        }

    if banner_leak:
        result["banner_note"] = (
            "El banner expone versión exacta o estado del servicio "
            "(facilita fingerprinting; conviene ofuscar server_tokens)."
        )
    else:
        result["banner_note"] = ""

    return result
