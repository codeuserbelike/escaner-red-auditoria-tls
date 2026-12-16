"""Flota sintética reproducible de 8 microservicios bancarios para auditoría.

Todos los nombres de host pertenecen al dominio ficticio ``caribedigital.local``
y nunca se envían paquetes de red a sistemas reales. La fecha de referencia fija
garantiza reportes y pruebas 100% deterministas en cualquier máquina o CI.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

ORGANIZATION_NAME = "Banco Caribe Digital (Flota Sintética)"
REFERENCE_DATE = date(2026, 6, 15)


def _expiry_iso(days_from_ref: int) -> str:
    """Devuelve una fecha ISO relativa a ``REFERENCE_DATE``."""
    return (REFERENCE_DATE + timedelta(days=days_from_ref)).isoformat()


def get_sample_fleet() -> list[dict[str, Any]]:
    """Retorna 8 endpoints sintéticos representativos de una arquitectura bancaria."""
    return [
        {
            "name": "api-gateway-prod",
            "host": "gateway.caribedigital.local",
            "environment": "Producción (DMZ)",
            "open_ports": [
                {"port": 443, "banner": "nginx/1.26.1", "exposure": "Pública (WAF)"},
            ],
            "tls": {
                "protocol": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "key_algorithm": "ECDSA",
                "key_size": 384,
                "signature_algorithm": "SHA384withECDSA",
                "not_after": _expiry_iso(210),
                "self_signed": False,
                "issuer": "DigiCert Global G2",
                "san_dns_names": [
                    "gateway.caribedigital.local",
                    "*.caribedigital.local",
                ],
            },
        },
        {
            "name": "core-banking-api",
            "host": "core.caribedigital.local",
            "environment": "Producción (Interna)",
            "open_ports": [
                {"port": 443, "banner": "Envoy/1.30", "exposure": "Interna"},
                {"port": 22, "banner": "OpenSSH_9.6p1", "exposure": "Red Gestión"},
            ],
            "tls": {
                "protocol": "TLSv1.3",
                "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
                "key_algorithm": "RSA",
                "key_size": 4096,
                "signature_algorithm": "SHA256withRSA",
                "not_after": _expiry_iso(145),
                "self_signed": False,
                "issuer": "CaribeDigital Enterprise CA",
                "san_dns_names": ["core.caribedigital.local"],
            },
        },
        {
            "name": "auth-oauth-service",
            "host": "auth.caribedigital.local",
            "environment": "Producción (DMZ)",
            "open_ports": [
                {"port": 443, "banner": "Kong/3.6.1", "exposure": "Pública (WAF)"},
            ],
            "tls": {
                "protocol": "TLSv1.2",
                "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "key_algorithm": "RSA",
                "key_size": 2048,
                "signature_algorithm": "SHA256withRSA",
                "not_after": _expiry_iso(22),
                "self_signed": False,
                "issuer": "DigiCert Global G2",
                "san_dns_names": ["auth.caribedigital.local"],
            },
        },
        {
            "name": "mobile-bff-service",
            "host": "mobile.caribedigital.local",
            "environment": "Producción (DMZ)",
            "open_ports": [
                {"port": 443, "banner": "nginx/1.24.0", "exposure": "Pública"},
                {"port": 80, "banner": "nginx/1.24.0", "exposure": "Pública"},
            ],
            "tls": {
                "protocol": "TLSv1.2",
                "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "key_algorithm": "RSA",
                "key_size": 2048,
                "signature_algorithm": "SHA256withRSA",
                "not_after": _expiry_iso(48),
                "self_signed": False,
                "issuer": "Let's Encrypt R3",
                "san_dns_names": ["mobile.caribedigital.local"],
            },
        },
        {
            "name": "legacy-payment-switch",
            "host": "pagos-legacy.caribedigital.local",
            "environment": "Producción (Legado)",
            "open_ports": [
                {"port": 443, "banner": "Apache/2.2.34", "exposure": "VLAN Pagos"},
                {"port": 23, "banner": "Linux telnetd", "exposure": "VLAN Pagos"},
                {"port": 21, "banner": "vsFTPd 2.3.4", "exposure": "VLAN Pagos"},
            ],
            "tls": {
                "protocol": "TLSv1.0",
                "cipher_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                "key_algorithm": "RSA",
                "key_size": 1024,
                "signature_algorithm": "SHA1withRSA",
                "not_after": _expiry_iso(-14),
                "self_signed": False,
                "issuer": "Legacy Internal CA v1",
                "san_dns_names": ["pagos-legacy.caribedigital.local"],
            },
        },
        {
            "name": "internal-admin-portal",
            "host": "admin.caribedigital.local",
            "environment": "Producción (Interna)",
            "open_ports": [
                {"port": 443, "banner": "Apache/2.4.58", "exposure": "Interna"},
                {"port": 22, "banner": "OpenSSH_8.9p1", "exposure": "Interna"},
            ],
            "tls": {
                "protocol": "TLSv1.1",
                "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                "key_algorithm": "RSA",
                "key_size": 2048,
                "signature_algorithm": "SHA256withRSA",
                "not_after": _expiry_iso(12),
                "self_signed": True,
                "issuer": "Self-Signed (admin.caribedigital.local)",
                "san_dns_names": ["portal-old.caribedigital.local"],
            },
        },
        {
            "name": "staging-db-cluster",
            "host": "db-staging.caribedigital.local",
            "environment": "Staging",
            "open_ports": [
                {"port": 5432, "banner": "PostgreSQL 15.4", "exposure": "Subred Staging"},
                {"port": 6379, "banner": "Redis 7.0.12 (NOAUTH)", "exposure": "Subred Staging"},
                {"port": 3306, "banner": "MySQL 8.0.35", "exposure": "Subred Staging"},
            ],
            "tls": {
                "protocol": "TLSv1.2",
                "cipher_suite": "TLS_RSA_WITH_RC4_128_SHA",
                "key_algorithm": "RSA",
                "key_size": 2048,
                "signature_algorithm": "SHA256withRSA",
                "not_after": _expiry_iso(-42),
                "self_signed": True,
                "issuer": "Self-Signed (db-staging)",
                "san_dns_names": ["db-staging.caribedigital.local"],
            },
        },
        {
            "name": "reporting-analytics-api",
            "host": "reportes.caribedigital.local",
            "environment": "Producción (Interna)",
            "open_ports": [
                {"port": 443, "banner": "gunicorn/21.2.0", "exposure": "Interna"},
                {"port": 27017, "banner": "MongoDB 6.0", "exposure": "Interna"},
            ],
            "tls": {
                "protocol": "TLSv1.2",
                "cipher_suite": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "key_algorithm": "ECDSA",
                "key_size": 256,
                "signature_algorithm": "SHA256withECDSA",
                "not_after": _expiry_iso(88),
                "self_signed": False,
                "issuer": "CaribeDigital Enterprise CA",
                "san_dns_names": ["reportes.caribedigital.local"],
            },
        },
    ]
