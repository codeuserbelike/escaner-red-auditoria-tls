"""Guardrails defensivos para restringir sondeos activos únicamente a loopback.

Este módulo garantiza por diseño que ninguna función de escaneo TCP/TLS pueda
enviar paquetes a direcciones IP privadas, públicas o dominios externos.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

ALLOWED_LOOPBACK_HOSTNAMES = {"localhost"}


def validate_loopback_target(target: str) -> str:
    """Valida que el objetivo sea estrictamente una dirección loopback local.

    Solo se permiten ``localhost``, direcciones IPv4 en ``127.0.0.0/8`` (como
    ``127.0.0.1``) y el loopback IPv6 ``::1``. Cualquier IP externa, IP de red
    local (RFC 1918) o dominio externo es rechazado sin siquiera realizar
    resolución DNS externa (evitando también ataques de DNS rebinding).

    Args:
        target: Dirección IP o nombre de host recibido por CLI o API.

    Returns:
        Dirección IP loopback normalizada (``"127.0.0.1"`` o ``"::1"``).

    Raises:
        ValueError: Si el objetivo está vacío o no corresponde a loopback.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError(
            "Objetivo inválido: debes especificar una dirección loopback "
            "(127.0.0.1, ::1 o localhost)."
        )

    cleaned = target.strip()
    if cleaned.lower() in ALLOWED_LOOPBACK_HOSTNAMES:
        return "127.0.0.1"

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"Objetivo rechazado por política defensiva: '{cleaned}' no es "
            "'localhost' ni una IP loopback válida. El escaneo activo contra "
            "dominios o redes externas está estrictamente bloqueado."
        ) from exc

    if not ip_obj.is_loopback:
        raise ValueError(
            f"Objetivo rechazado por política defensiva: '{ip_obj}' no es una "
            "dirección loopback (solo se permite 127.0.0.1, ::1 o localhost)."
        )

    return str(ip_obj)


def validate_ports(ports: Iterable[int]) -> list[int]:
    """Valida y normaliza una secuencia de puertos TCP (rango 1–65535)."""
    normalized: set[int] = set()
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"Puerto inválido: {port!r} (debe ser un entero).")
        if not (1 <= port <= 65535):
            raise ValueError(
                f"Puerto fuera de rango TCP válido (1–65535): {port}."
            )
        normalized.add(port)

    if not normalized:
        raise ValueError("Debes proporcionar al menos un puerto TCP para auditar.")

    return sorted(normalized)
