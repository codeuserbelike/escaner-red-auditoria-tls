"""Pruebas unitarias para el Auditor Defensivo de Red y TLS/X.509."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import socket
import threading

import pytest

from main import build_audit_report
from src.guardrails import validate_loopback_target
from src.html_report import generate_html_report
from src.port_scanner import audit_service_inventory, scan_localhost_ports
from src.risk_catalog import classify_port
from src.sample_fleet import REFERENCE_DATE, get_sample_fleet
from src.tls_auditor import (
    audit_tls_endpoint,
    audit_tls_fleet,
    calculate_fleet_risk_score,
)


def test_guardrail_blocks_external_ips_and_allows_loopback() -> None:
    """El guardrail debe permitir loopback y bloquear cualquier IP o dominio externo."""
    assert validate_loopback_target("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_target("localhost") == "127.0.0.1"
    assert validate_loopback_target("::1") == "::1"

    for blocked in ("8.8.8.8", "192.168.1.1", "10.0.0.1", "example.com", ""):
        with pytest.raises(ValueError):
            validate_loopback_target(blocked)

    # También debe impedir que scan_localhost_ports intente escanear IPs externas
    with pytest.raises(ValueError):
        scan_localhost_ports(host="8.8.8.8", ports=[80])


def test_loopback_scanner_detects_ephemeral_listener() -> None:
    """Detecta un servidor TCP local en puerto efímero sobre 127.0.0.1 y captura su banner."""
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    server_sock.settimeout(3.0)
    open_port = server_sock.getsockname()[1]

    # Reservamos y cerramos otro puerto efímero para probar detección de puerto cerrado
    tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_sock.bind(("127.0.0.1", 0))
    closed_port = tmp_sock.getsockname()[1]
    tmp_sock.close()

    def _serve_once() -> None:
        try:
            conn, _ = server_sock.accept()
            with conn:
                conn.sendall(b"AuditLoopbackTest/1.0\r\n")
        except OSError:
            pass
        finally:
            server_sock.close()

    worker = threading.Thread(target=_serve_once, daemon=True)
    worker.start()

    try:
        result = scan_localhost_ports(
            host="127.0.0.1",
            ports=[open_port, closed_port],
            timeout=1.0,
        )
    finally:
        worker.join(timeout=2.0)

    assert result["target"] == "127.0.0.1"
    assert result["open_count"] == 1
    assert result["closed_count"] == 1
    detected = result["open_ports"][0]
    assert detected["port"] == open_port
    assert "AuditLoopbackTest/1.0" in detected["banner"]


def test_risk_catalog_severity_classification() -> None:
    """Clasifica correctamente la severidad de puertos críticos, altos, medios y bajos."""
    assert classify_port(23)["severity"] == "CRÍTICA"  # Telnet
    assert classify_port(21)["severity"] == "CRÍTICA"  # FTP

    for high_port in (80, 6379, 5432, 3306, 27017):
        assert classify_port(high_port)["severity"] == "ALTA"

    ssh_info = classify_port(22, banner="OpenSSH_8.9p1")
    assert ssh_info["severity"] == "MEDIA"
    assert ssh_info["banner_leak"] is True

    https_info = classify_port(443)
    assert https_info["severity"] == "BAJA"
    assert https_info["encrypted"] is True


def test_tls_auditor_flags_insecure_vs_clean_endpoint() -> None:
    """Detecta TLSv1.0, cifrado débil, RSA-1024, SHA-1 y vencimiento frente a un TLSv1.3 limpio."""
    ref = date(2026, 6, 15)

    insecure_endpoint = {
        "name": "legacy-test",
        "host": "legacy.caribedigital.local",
        "environment": "Producción",
        "tls": {
            "protocol": "TLSv1.0",
            "cipher_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "key_algorithm": "RSA",
            "key_size": 1024,
            "signature_algorithm": "SHA1withRSA",
            "not_after": "2026-05-01",
            "self_signed": True,
            "issuer": "Self-Signed Legacy",
            "san_dns_names": ["otro-host.caribedigital.local"],
        },
    }
    bad_result = audit_tls_endpoint(insecure_endpoint, reference_date=ref)
    bad_categories = {f["category"] for f in bad_result["findings"]}

    assert bad_result["grade"] == "F"
    assert bad_result["overall_status"] == "CRÍTICA"
    assert bad_result["days_to_expiry"] < 0
    assert {
        "Protocolo TLS",
        "Cipher Suite",
        "Clave Pública",
        "Firma X.509",
        "Expiración",
        "Confianza / SAN",
    }.issubset(bad_categories)

    clean_endpoint = {
        "name": "gateway-clean",
        "host": "gateway.caribedigital.local",
        "environment": "Producción",
        "tls": {
            "protocol": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_algorithm": "ECDSA",
            "key_size": 384,
            "signature_algorithm": "SHA384withECDSA",
            "not_after": "2027-01-15",
            "self_signed": False,
            "issuer": "DigiCert Global G2",
            "san_dns_names": ["gateway.caribedigital.local"],
        },
    }
    good_result = audit_tls_endpoint(clean_endpoint, reference_date=ref)

    assert good_result["findings_count"] == 0
    assert good_result["overall_status"] == "ÓPTIMA"
    assert good_result["grade"] == "A+"


def test_fleet_risk_score_calculation() -> None:
    """Calcula un Risk Score (0-100) coherente entre flota vulnerable y flota limpia."""
    fleet = get_sample_fleet()
    port_audit = audit_service_inventory(fleet)
    tls_audit = audit_tls_fleet(fleet, reference_date=REFERENCE_DATE)
    risk = calculate_fleet_risk_score(port_audit, tls_audit)

    assert 0.0 <= risk["risk_score"] <= 100.0
    assert risk["risk_level"] in {"ALTO", "CRÍTICO"}
    assert risk["endpoints_with_critical"] >= 3

    # Una flota compuesta solo por el endpoint limpio debe obtener riesgo BAJO
    clean_only = [fleet[0]]
    clean_risk = calculate_fleet_risk_score(
        audit_service_inventory(clean_only),
        audit_tls_fleet(clean_only, reference_date=REFERENCE_DATE),
    )
    assert clean_risk["risk_score"] <= 15.0
    assert clean_risk["risk_level"] == "BAJO"
    assert clean_risk["risk_score"] < risk["risk_score"]


def test_html_report_generation(tmp_path: Path) -> None:
    """Genera el reporte HTML autocontenido con KPIs, endpoints y aviso ético."""
    report = build_audit_report()
    out_file = tmp_path / "reporte_red_tls.html"
    generated = generate_html_report(report, output_path=out_file)

    assert generated.exists()
    content = generated.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "Auditoría de Red, Puertos TCP y Postura TLS / X.509" in content
    assert "legacy-payment-switch" in content
    assert str(report["risk_summary"]["risk_score"]) in content
    assert "SOLO LOOPBACK" in content
