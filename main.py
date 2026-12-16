"""Punto de entrada CLI del Auditor Defensivo de Red y Postura TLS/X.509.

Uso básico (auditoría reproducible sobre flota bancaria sintética):
    python main.py

Uso opcional con escaneo seguro sobre loopback local:
    python main.py --localhost-ports 8000,8080
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from src.charts import generate_charts
from src.guardrails import validate_loopback_target
from src.html_report import generate_html_report
from src.port_scanner import audit_service_inventory, scan_localhost_ports
from src.sample_fleet import ORGANIZATION_NAME, REFERENCE_DATE, get_sample_fleet
from src.tls_auditor import audit_tls_fleet, calculate_fleet_risk_score


def parse_ports_arg(raw_ports: str) -> list[int]:
    """Convierte una cadena separada por comas (ej. '8000,8080') en lista de enteros."""
    ports: list[int] = []
    for token in raw_ports.split(","):
        cleaned = token.strip()
        if not cleaned:
            continue
        try:
            ports.append(int(cleaned))
        except ValueError as exc:
            raise ValueError(
                f"Puerto inválido en --localhost-ports: '{cleaned}'."
            ) from exc
    if not ports:
        raise ValueError("Debes indicar al menos un puerto válido en --localhost-ports.")
    return ports


def build_audit_report(
    loopback_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ejecuta la auditoría completa de puertos y TLS sobre la flota sintética."""
    fleet = get_sample_fleet()
    port_audit = audit_service_inventory(fleet)
    tls_audit = audit_tls_fleet(fleet, reference_date=REFERENCE_DATE)
    risk_summary = calculate_fleet_risk_score(port_audit, tls_audit)

    return {
        "metadata": {
            "project": "escaner-red-auditoria-tls",
            "organization": ORGANIZATION_NAME,
            "reference_date": REFERENCE_DATE.isoformat(),
            "scope": "defensive_synthetic_and_loopback_only",
        },
        "risk_summary": risk_summary,
        "port_audit": port_audit,
        "tls_audit": tls_audit,
        "loopback_scan": loopback_scan,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Auditor defensivo de exposición de puertos (solo loopback) y "
            "postura TLS/X.509."
        )
    )
    parser.add_argument(
        "--localhost-ports",
        type=str,
        default=None,
        help="Lista opcional de puertos TCP locales separados por coma (ej. 8000,8080).",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host loopback para --localhost-ports (solo 127.0.0.1, ::1 o localhost).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Timeout por puerto TCP en segundos para el escaneo en loopback (default: 0.5).",
    )
    parser.add_argument(
        "--skip-charts",
        action="store_true",
        help="Omite la regeneración de gráficos PNG en docs/img/.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    loopback_scan: dict[str, Any] | None = None
    if args.localhost_ports is not None:
        try:
            # Validación defensiva estricta antes de abrir cualquier socket
            validated_host = validate_loopback_target(args.host)
            ports = parse_ports_arg(args.localhost_ports)
            loopback_scan = scan_localhost_ports(
                host=validated_host,
                ports=ports,
                timeout=args.timeout,
            )
        except ValueError as err:
            print(f"[GUARDRAIL BLOQUEADO] {err}", file=sys.stderr)
            return 2

    report = build_audit_report(loopback_scan=loopback_scan)

    # 1. Guardar resumen estructurado en JSON
    json_path = Path("reports/resumen_red_tls.json")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # 2. Generar reporte HTML autocontenido en modo oscuro
    html_path = generate_html_report(report, output_path=Path("output/reporte_red_tls.html"))

    # 3. Generar los 3 gráficos PNG
    chart_paths: list[Path] = []
    if not args.skip_charts:
        chart_paths = generate_charts(report, output_dir=Path("docs/img"))

    # Resumen en consola
    risk = report["risk_summary"]
    port_audit = report["port_audit"]
    tls_audit = report["tls_audit"]

    print("=" * 68)
    print(" AUDITORÍA DEFENSIVA DE RED Y TLS/X.509 — RESUMEN EJECUTIVO")
    print("=" * 68)
    print(f" Organización      : {report['metadata']['organization']}")
    print(f" Fecha de análisis : {report['metadata']['reference_date']}")
    print(f" Microservicios    : {tls_audit['total_endpoints']}")
    print(
        f" Risk Score (0-100): {risk['risk_score']} / 100 "
        f"(Nivel: {risk['risk_level']} | Postura: {risk['security_posture_score']}%)"
    )
    print(
        f" Puertos abiertos  : {port_audit['total_open_ports']} "
        f"(CRÍTICA={port_audit['severity_counts']['CRÍTICA']}, "
        f"ALTA={port_audit['severity_counts']['ALTA']}, "
        f"MEDIA={port_audit['severity_counts']['MEDIA']}, "
        f"BAJA={port_audit['severity_counts']['BAJA']})"
    )
    print(
        f" Hallazgos TLS/Cert: {tls_audit['total_findings']} "
        f"(CRÍTICA={tls_audit['severity_counts']['CRÍTICA']}, "
        f"ALTA={tls_audit['severity_counts']['ALTA']}, "
        f"MEDIA={tls_audit['severity_counts']['MEDIA']})"
    )

    if loopback_scan is not None:
        print("-" * 68)
        print(
            f" Escaneo Loopback ({loopback_scan['target']}): "
            f"{loopback_scan['open_count']} abiertos / "
            f"{loopback_scan['total_scanned']} sondeados "
            f"({loopback_scan['duration_ms']} ms)"
        )
        for item in loopback_scan["open_ports"]:
            print(
                f"   - {item['port']}/tcp ({item['service']}) "
                f"[{item['severity']}] banner='{item['banner'] or 'n/a'}'"
            )

    print("-" * 68)
    print(f" Reporte JSON : {json_path}")
    print(f" Reporte HTML : {html_path}")
    if chart_paths:
        print(" Gráficos PNG :")
        for path in chart_paths:
            print(f"   - {path}")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
