"""Módulo 1: Escáner concurrente de puertos en loopback y auditor de inventario.

Incluye dos modos complementarios:
1. Escaneo TCP activo estrictamente limitado a loopback (127.0.0.1 / ::1) con
   ThreadPoolExecutor y banner grabbing ligero.
2. Modo de simulación offline (`audit_service_inventory`) para auditar flotas
   sintéticas de microservicios de manera 100% reproducible en CI y demos.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import time
from typing import Any, Iterable

from src.guardrails import validate_loopback_target, validate_ports
from src.risk_catalog import SEVERITY_ORDER, classify_port

HTTP_PROBE_PORTS = {80, 8000, 8080, 8888}
DEFAULT_LOOPBACK_PORTS = (22, 80, 443, 3306, 5432, 6379, 8000, 8080)


def _sanitize_banner(raw: bytes, max_len: int = 120) -> str:
    """Limpia un banner binario/TCP a una línea legible y segura."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    first_line = text.splitlines()[0].strip()
    printable = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in first_line)
    return " ".join(printable.split())[:max_len]


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Intenta leer un banner inicial ligero sin enviar payloads intrusivos."""
    sock.settimeout(min(timeout, 0.4))
    try:
        data = sock.recv(512)
        if data:
            return _sanitize_banner(data)
    except OSError:
        pass

    # En puertos HTTP locales, una petición HEAD mínima ayuda a leer el header Server
    if port in HTTP_PROBE_PORTS:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(512)
            if data:
                for line in data.decode("utf-8", errors="replace").splitlines():
                    if line.lower().startswith("server:"):
                        return _sanitize_banner(line.split(":", 1)[1].encode("utf-8"))
                return _sanitize_banner(data)
        except OSError:
            return ""

    return ""


def scan_port(host: str, port: int, timeout: float = 0.5) -> dict[str, Any]:
    """Sondea un único puerto TCP en loopback y realiza banner grabbing ligero."""
    resolved_ip = validate_loopback_target(host)
    validate_ports([port])

    family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
    addr = (resolved_ip, port, 0, 0) if family == socket.AF_INET6 else (resolved_ip, port)

    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result_code = sock.connect_ex(addr)
        if result_code != 0:
            return {
                "host": resolved_ip,
                "port": port,
                "state": "closed",
                "banner": "",
            }

        banner = _grab_banner(sock, port, timeout)

    classification = classify_port(port, banner=banner)
    return {
        "host": resolved_ip,
        "state": "open",
        **classification,
    }


def scan_localhost_ports(
    host: str = "127.0.0.1",
    ports: Iterable[int] = DEFAULT_LOOPBACK_PORTS,
    timeout: float = 0.5,
    max_workers: int = 16,
) -> dict[str, Any]:
    """Escanea concurrentemente puertos TCP exclusivamente en loopback.

    Raises:
        ValueError: Si ``host`` no es una dirección loopback válida o los
            puertos están fuera de rango.
    """
    resolved_ip = validate_loopback_target(host)
    port_list = validate_ports(ports)

    started = time.perf_counter()
    open_ports: list[dict[str, Any]] = []
    closed_count = 0

    worker_count = max(1, min(max_workers, len(port_list)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(scan_port, resolved_ip, port, timeout): port
            for port in port_list
        }
        for future in as_completed(futures):
            result = future.result()
            if result["state"] == "open":
                open_ports.append(result)
            else:
                closed_count += 1

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    open_ports.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["port"]))

    sev_counts = Counter(item["severity"] for item in open_ports)
    return {
        "mode": "live_loopback",
        "target": resolved_ip,
        "ports_scanned": port_list,
        "total_scanned": len(port_list),
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "duration_ms": elapsed_ms,
        "open_ports": open_ports,
        "severity_counts": {
            "CRÍTICA": sev_counts.get("CRÍTICA", 0),
            "ALTA": sev_counts.get("ALTA", 0),
            "MEDIA": sev_counts.get("MEDIA", 0),
            "BAJA": sev_counts.get("BAJA", 0),
        },
    }


def audit_service_inventory(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    """Audita en modo offline un inventario sintético de servicios y puertos.

    Permite evaluar la postura de exposición de puertos de una flota completa
    sin enviar tráfico de red externo, ideal para CI y reportes reproducibles.
    """
    findings: list[dict[str, Any]] = []
    per_endpoint: dict[str, list[dict[str, Any]]] = {}
    service_summary: dict[tuple[int, str, str], dict[str, Any]] = {}

    for endpoint in endpoints:
        ep_name = endpoint["name"]
        ep_host = endpoint["host"]
        ep_env = endpoint.get("environment", "Producción")
        ep_findings: list[dict[str, Any]] = []

        for port_entry in endpoint.get("open_ports", []):
            port = int(port_entry["port"])
            banner = str(port_entry.get("banner", ""))
            exposure = str(port_entry.get("exposure", "Interna"))
            classified = classify_port(port, banner=banner)

            record = {
                "endpoint": ep_name,
                "host": ep_host,
                "environment": ep_env,
                "exposure": exposure,
                **classified,
            }
            findings.append(record)
            ep_findings.append(record)

            key = (port, classified["service"], classified["severity"])
            if key not in service_summary:
                service_summary[key] = {
                    "port": port,
                    "service": classified["service"],
                    "severity": classified["severity"],
                    "encrypted": classified["encrypted"],
                    "count": 0,
                    "endpoints": [],
                }
            service_summary[key]["count"] += 1
            service_summary[key]["endpoints"].append(ep_name)

        ep_findings.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["port"]))
        per_endpoint[ep_name] = ep_findings

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER[item["severity"]],
            item["port"],
            item["endpoint"],
        )
    )

    sev_counts = Counter(item["severity"] for item in findings)
    services_ranked = sorted(
        service_summary.values(),
        key=lambda item: (SEVERITY_ORDER[item["severity"]], -item["count"], item["port"]),
    )

    risky_ports = [f for f in findings if f["severity"] in {"CRÍTICA", "ALTA"}]
    banner_leaks = [f for f in findings if f["banner_leak"]]

    return {
        "mode": "offline_inventory",
        "total_endpoints": len(endpoints),
        "total_open_ports": len(findings),
        "high_or_critical_ports": len(risky_ports),
        "banner_disclosure_count": len(banner_leaks),
        "severity_counts": {
            "CRÍTICA": sev_counts.get("CRÍTICA", 0),
            "ALTA": sev_counts.get("ALTA", 0),
            "MEDIA": sev_counts.get("MEDIA", 0),
            "BAJA": sev_counts.get("BAJA", 0),
        },
        "services_summary": services_ranked,
        "findings": findings,
        "per_endpoint": per_endpoint,
    }
