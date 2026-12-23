"""Módulo 2: Auditor de configuración TLS, certificados X.509 y score de riesgo."""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime
import re
import socket
import ssl
from typing import Any

from src.guardrails import validate_loopback_target, validate_ports
from src.risk_catalog import SEVERITY_ORDER, SEVERITY_RISK_WEIGHTS

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "NONE"}
CRITICAL_CIPHER_TOKENS = ("NULL", "EXPORT", "ANON", "RC4", "3DES", "DES_CBC", "MD5")
CBC_SHA1_PATTERN = re.compile(r"CBC[-_]SHA1?(?:$|[^0-9])", re.IGNORECASE)
WEAK_SIGNATURE_TOKENS = ("SHA1", "SHA-1", "MD5")


def _parse_iso_date(value: str | date) -> date:
    """Convierte una fecha ISO (YYYY-MM-DD) o `date` en objeto `date`."""
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    return date.fromisoformat(str(value)[:10])


def _hostname_matches_san(hostname: str, san_dns_names: list[str]) -> bool:
    """Verifica coincidencia RFC de hostname contra entradas SAN (soporta wildcard)."""
    host = hostname.strip().lower().rstrip(".")
    if not host or not san_dns_names:
        return False

    for raw_pattern in san_dns_names:
        pattern = raw_pattern.strip().lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*.") and pattern.count("*") == 1:
            suffix = pattern[2:]
            # Wildcard de un solo nivel: *.ejemplo.local coincide con api.ejemplo.local
            if host.endswith("." + suffix):
                prefix = host[: -(len(suffix) + 1)]
                if prefix and "." not in prefix:
                    return True
    return False


def _evaluate_protocol(protocol: str) -> tuple[str, dict[str, Any] | None]:
    """Evalúa la versión de protocolo TLS negociada."""
    proto = protocol.strip()
    if proto == "TLSv1.3":
        return "ÓPTIMA", None
    if proto == "TLSv1.2":
        return "OK", None
    if proto == "NONE":
        return "CRÍTICA", {
            "category": "Protocolo TLS",
            "severity": "CRÍTICA",
            "title": "Servicio sin cifrado TLS",
            "evidence": "protocol=NONE",
            "remediation": "Habilitar TLS 1.3 (o TLS 1.2 como mínimo) en el endpoint.",
        }
    if proto in DEPRECATED_PROTOCOLS:
        return "CRÍTICA", {
            "category": "Protocolo TLS",
            "severity": "CRÍTICA",
            "title": f"Protocolo TLS deprecado ({proto})",
            "evidence": f"protocol={proto} (deprecado por RFC 8996)",
            "remediation": (
                f"Deshabilitar {proto} en el balanceador/servidor y migrar a "
                "TLSv1.2 (AEAD) o TLSv1.3."
            ),
        }
    return "ALTA", {
        "category": "Protocolo TLS",
        "severity": "ALTA",
        "title": f"Protocolo TLS no reconocido ({proto})",
        "evidence": f"protocol={proto}",
        "remediation": "Configurar explícitamente TLSv1.2 o TLSv1.3.",
    }


def _evaluate_cipher(cipher_suite: str) -> dict[str, Any] | None:
    """Evalúa la fortaleza de la cipher suite negociada."""
    cipher_upper = cipher_suite.upper()
    for token in CRITICAL_CIPHER_TOKENS:
        if token in cipher_upper:
            return {
                "category": "Cipher Suite",
                "severity": "CRÍTICA",
                "title": f"Cipher suite rota o insegura ({token})",
                "evidence": cipher_suite,
                "remediation": (
                    "Deshabilitar cifrados débiles (RC4, 3DES, NULL, EXPORT) y "
                    "restringir a suites AEAD con PFS (AES-GCM o CHACHA20-POLY1305)."
                ),
            }

    if CBC_SHA1_PATTERN.search(cipher_upper):
        return {
            "category": "Cipher Suite",
            "severity": "ALTA",
            "title": "Cipher suite CBC con MAC SHA-1 obsoleto",
            "evidence": cipher_suite,
            "remediation": (
                "Reemplazar suites CBC-SHA1 por cifrados AEAD modernos "
                "(TLS_AES_256_GCM_SHA384 o ECDHE-*-AES256-GCM-SHA384)."
            ),
        }

    return None


def _compute_tls_grade(findings: list[dict[str, Any]], protocol_status: str) -> str:
    """Calcula una calificación estilo SSL Labs simplificada (A+ a F)."""
    severities = {f["severity"] for f in findings}
    if "CRÍTICA" in severities:
        return "F"
    if "ALTA" in severities:
        return "C"
    if "MEDIA" in severities:
        return "B"
    if protocol_status == "ÓPTIMA":
        return "A+"
    return "A"


def audit_tls_endpoint(
    endpoint: dict[str, Any],
    reference_date: date | None = None,
) -> dict[str, Any]:
    """Audita la configuración TLS y el certificado X.509 de un endpoint."""
    ref_date = reference_date or date.today()
    tls = endpoint["tls"]

    ep_name = endpoint["name"]
    ep_host = endpoint["host"]
    ep_env = endpoint.get("environment", "Producción")

    protocol = str(tls["protocol"])
    cipher_suite = str(tls["cipher_suite"])
    key_algorithm = str(tls.get("key_algorithm", "RSA")).upper()
    key_size = int(tls.get("key_size", 2048))
    signature_algorithm = str(tls.get("signature_algorithm", "SHA256withRSA"))
    not_after = _parse_iso_date(tls["not_after"])
    days_to_expiry = (not_after - ref_date).days
    self_signed = bool(tls.get("self_signed", False))
    issuer = str(tls.get("issuer", "Desconocido"))
    san_dns_names = list(tls.get("san_dns_names", []))

    findings: list[dict[str, Any]] = []

    # 1. Protocolo TLS
    protocol_status, proto_finding = _evaluate_protocol(protocol)
    if proto_finding:
        findings.append(proto_finding)

    # 2. Fortaleza de Cipher Suite
    cipher_finding = _evaluate_cipher(cipher_suite)
    if cipher_finding:
        findings.append(cipher_finding)

    # 3. Tamaño de llave criptográfica
    if key_algorithm == "RSA" and key_size < 2048:
        findings.append(
            {
                "category": "Clave Pública",
                "severity": "CRÍTICA",
                "title": f"Clave RSA insuficiente ({key_size} bits)",
                "evidence": f"{key_algorithm}-{key_size} (mínimo seguro: 2048 bits)",
                "remediation": (
                    "Reemitir el certificado con clave RSA de al menos 2048/4096 "
                    "bits o migrar a ECDSA P-256/P-384."
                ),
            }
        )
    elif key_algorithm == "ECDSA" and key_size < 256:
        findings.append(
            {
                "category": "Clave Pública",
                "severity": "ALTA",
                "title": f"Clave ECDSA débil ({key_size} bits)",
                "evidence": f"{key_algorithm}-{key_size} (mínimo recomendado: 256 bits)",
                "remediation": "Reemitir el certificado con curva P-256 o P-384.",
            }
        )

    # 4. Algoritmo de firma X.509
    sig_upper = signature_algorithm.upper()
    if any(token in sig_upper for token in WEAK_SIGNATURE_TOKENS):
        findings.append(
            {
                "category": "Firma X.509",
                "severity": "CRÍTICA",
                "title": f"Algoritmo de firma obsoleto ({signature_algorithm})",
                "evidence": f"signature={signature_algorithm}",
                "remediation": (
                    "Sustituir certificados firmados con SHA-1/MD5 por firmas "
                    "SHA-256 o SHA-384 emitidas por una CA vigente."
                ),
            }
        )

    # 5. Ventana de expiración del certificado
    if days_to_expiry < 0:
        expiry_status = "VENCIDO"
        findings.append(
            {
                "category": "Expiración",
                "severity": "CRÍTICA",
                "title": f"Certificado X.509 vencido (hace {abs(days_to_expiry)} días)",
                "evidence": f"not_after={not_after.isoformat()} ({days_to_expiry} días)",
                "remediation": (
                    "Renovar y desplegar inmediatamente un certificado válido e "
                    "implementar automatización ACME/cert-manager."
                ),
            }
        )
    elif days_to_expiry < 30:
        expiry_status = "URGENTE (<30d)"
        findings.append(
            {
                "category": "Expiración",
                "severity": "ALTA",
                "title": f"Certificado próximo a expirar ({days_to_expiry} días)",
                "evidence": f"not_after={not_after.isoformat()} ({days_to_expiry} días)",
                "remediation": (
                    "Programar renovación urgente antes de 7 días y configurar "
                    "alertas tempranas de ciclo de vida PKI."
                ),
            }
        )
    elif days_to_expiry < 60:
        expiry_status = "PREVENTIVO (<60d)"
        findings.append(
            {
                "category": "Expiración",
                "severity": "MEDIA",
                "title": f"Renovación recomendada pronto ({days_to_expiry} días)",
                "evidence": f"not_after={not_after.isoformat()} ({days_to_expiry} días)",
                "remediation": (
                    "Planificar la rotación del certificado dentro de la ventana "
                    "de mantenimiento del próximo mes."
                ),
            }
        )
    else:
        expiry_status = "VIGENTE"

    # 6. Confianza PKI (autofirmado) y coincidencia SAN
    if self_signed:
        findings.append(
            {
                "category": "Confianza / SAN",
                "severity": "ALTA",
                "title": "Certificado autofirmado (sin cadena CA confiable)",
                "evidence": f"issuer={issuer} (self_signed=True)",
                "remediation": (
                    "Emitir certificado mediante la PKI corporativa o una CA "
                    "pública confiable para evitar bypasses de verificación."
                ),
            }
        )

    san_match = _hostname_matches_san(ep_host, san_dns_names)
    if not san_match:
        san_preview = ", ".join(san_dns_names) if san_dns_names else "(vacío)"
        findings.append(
            {
                "category": "Confianza / SAN",
                "severity": "ALTA",
                "title": "Hostname no coincide con SAN del certificado",
                "evidence": f"host={ep_host} vs SAN=[{san_preview}]",
                "remediation": (
                    "Reemitir el certificado incluyendo el FQDN exacto del "
                    "servicio en la extensión Subject Alternative Name (SAN)."
                ),
            }
        )

    # Enriquecer cada hallazgo con contexto de endpoint y ordenar por severidad
    enriched_findings = [
        {
            "endpoint": ep_name,
            "host": ep_host,
            "environment": ep_env,
            **finding,
        }
        for finding in findings
    ]
    enriched_findings.sort(key=lambda item: SEVERITY_ORDER[item["severity"]])

    if enriched_findings:
        overall_status = enriched_findings[0]["severity"]
    else:
        overall_status = protocol_status

    grade = _compute_tls_grade(enriched_findings, protocol_status)

    return {
        "endpoint": ep_name,
        "host": ep_host,
        "environment": ep_env,
        "protocol": protocol,
        "protocol_status": protocol_status,
        "cipher_suite": cipher_suite,
        "key_algorithm": key_algorithm,
        "key_size": key_size,
        "signature_algorithm": signature_algorithm,
        "issuer": issuer,
        "self_signed": self_signed,
        "san_dns_names": san_dns_names,
        "san_match": san_match,
        "not_after": not_after.isoformat(),
        "days_to_expiry": days_to_expiry,
        "expiry_status": expiry_status,
        "overall_status": overall_status,
        "grade": grade,
        "findings_count": len(enriched_findings),
        "findings": enriched_findings,
    }


def audit_tls_fleet(
    endpoints: list[dict[str, Any]],
    reference_date: date | None = None,
) -> dict[str, Any]:
    """Audita la postura TLS y certificados X.509 de toda la flota."""
    ref_date = reference_date or date.today()
    endpoint_results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []

    for endpoint in endpoints:
        result = audit_tls_endpoint(endpoint, reference_date=ref_date)
        endpoint_results.append(result)
        all_findings.extend(result["findings"])

    all_findings.sort(
        key=lambda item: (
            SEVERITY_ORDER[item["severity"]],
            item["endpoint"],
            item["category"],
        )
    )

    sev_counts = Counter(item["severity"] for item in all_findings)
    protocol_counts = Counter(ep["protocol"] for ep in endpoint_results)
    category_counts = Counter(item["category"] for item in all_findings)
    grade_counts = Counter(ep["grade"] for ep in endpoint_results)

    expired_count = sum(1 for ep in endpoint_results if ep["days_to_expiry"] < 0)
    expiring_30d = sum(
        1 for ep in endpoint_results if 0 <= ep["days_to_expiry"] < 30
    )
    expiring_60d = sum(
        1 for ep in endpoint_results if 30 <= ep["days_to_expiry"] < 60
    )

    return {
        "reference_date": ref_date.isoformat(),
        "total_endpoints": len(endpoint_results),
        "total_findings": len(all_findings),
        "severity_counts": {
            "CRÍTICA": sev_counts.get("CRÍTICA", 0),
            "ALTA": sev_counts.get("ALTA", 0),
            "MEDIA": sev_counts.get("MEDIA", 0),
            "BAJA": sev_counts.get("BAJA", 0),
        },
        "protocol_counts": dict(protocol_counts),
        "category_counts": dict(category_counts),
        "grade_counts": dict(grade_counts),
        "certificate_health": {
            "expired": expired_count,
            "expiring_lt_30d": expiring_30d,
            "expiring_30_to_60d": expiring_60d,
            "healthy_ge_60d": len(endpoint_results) - expired_count - expiring_30d - expiring_60d,
        },
        "endpoints": endpoint_results,
        "findings": all_findings,
    }


def calculate_fleet_risk_score(
    port_audit: dict[str, Any],
    tls_audit: dict[str, Any],
) -> dict[str, Any]:
    """Calcula el Índice de Riesgo de Red y TLS (0–100) para la flota.

    Escala:
        - 0–24: BAJO (postura saludable)
        - 25–49: MODERADO (requiere mejoras planificadas)
        - 50–74: ALTO (exposición relevante; acción prioritaria)
        - 75–100: CRÍTICO (riesgo inmediato en producción)
    """
    tls_by_ep = {ep["endpoint"]: ep for ep in tls_audit.get("endpoints", [])}
    ports_by_ep = port_audit.get("per_endpoint", {})
    endpoint_names = list(dict.fromkeys(list(tls_by_ep.keys()) + list(ports_by_ep.keys())))

    if not endpoint_names:
        return {
            "risk_score": 0.0,
            "security_posture_score": 100.0,
            "risk_level": "BAJO",
            "endpoints_with_critical": 0,
            "per_endpoint_risk": {},
        }

    per_endpoint_risk: dict[str, int] = {}
    endpoints_with_critical = 0

    for ep_name in endpoint_names:
        port_items = ports_by_ep.get(ep_name, [])
        tls_items = tls_by_ep.get(ep_name, {}).get("findings", [])

        port_points = sum(SEVERITY_RISK_WEIGHTS[p["severity"]] for p in port_items)
        tls_points = sum(SEVERITY_RISK_WEIGHTS[t["severity"]] for t in tls_items)
        endpoint_score = min(100, port_points + tls_points)
        per_endpoint_risk[ep_name] = endpoint_score

        has_critical = any(p["severity"] == "CRÍTICA" for p in port_items) or any(
            t["severity"] == "CRÍTICA" for t in tls_items
        )
        if has_critical:
            endpoints_with_critical += 1

    mean_ep_risk = sum(per_endpoint_risk.values()) / len(endpoint_names)
    critical_ratio_score = (endpoints_with_critical / len(endpoint_names)) * 100.0

    # Riesgo base promedio + prima por radio de impacto de servicios con hallazgos críticos
    raw_score = mean_ep_risk + (0.35 * critical_ratio_score)
    risk_score = round(max(0.0, min(100.0, raw_score)), 1)
    posture_score = round(100.0 - risk_score, 1)

    if risk_score >= 75:
        risk_level = "CRÍTICO"
    elif risk_score >= 50:
        risk_level = "ALTO"
    elif risk_score >= 25:
        risk_level = "MODERADO"
    else:
        risk_level = "BAJO"

    return {
        "risk_score": risk_score,
        "security_posture_score": posture_score,
        "risk_level": risk_level,
        "mean_endpoint_risk": round(mean_ep_risk, 1),
        "endpoints_with_critical": endpoints_with_critical,
        "total_endpoints": len(endpoint_names),
        "per_endpoint_risk": per_endpoint_risk,
    }


def inspect_localhost_tls(
    host: str = "127.0.0.1",
    port: int = 443,
    timeout: float = 1.0,
) -> dict[str, Any]:
    """Inspecciona el handshake TLS de un servicio local (solo loopback)."""
    resolved_ip = validate_loopback_target(host)
    validate_ports([port])

    context = ssl.create_default_context()
    # Rechaza explícitamente SSLv3/TLS 1.0/TLS 1.1 (obsoletos según RFC 8996 y PCI-DSS v4.0).
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((resolved_ip, port), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            cipher = tls_sock.cipher()
            return {
                "host": resolved_ip,
                "port": port,
                "protocol": tls_sock.version() or "NONE",
                "cipher_suite": cipher[0] if cipher else "UNKNOWN",
                "cipher_bits": cipher[2] if cipher else 0,
            }
