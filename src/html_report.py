"""Generador de reporte ejecutivo HTML autocontenido en modo oscuro."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

SEVERITY_BADGE_CLASS = {
    "CRÍTICA": "badge-critica",
    "ALTA": "badge-alta",
    "MEDIA": "badge-media",
    "BAJA": "badge-baja",
    "OK": "badge-baja",
    "ÓPTIMA": "badge-optima",
}

GRADE_BADGE_CLASS = {
    "A+": "badge-optima",
    "A": "badge-baja",
    "B": "badge-media",
    "C": "badge-alta",
    "F": "badge-critica",
}


def _badge(label: str, mapping: dict[str, str] = SEVERITY_BADGE_CLASS) -> str:
    cls = mapping.get(label, "badge-media")
    return f'<span class="badge {cls}">{html.escape(label)}</span>'


def generate_html_report(
    report: dict[str, Any],
    output_path: Path | str = Path("output/reporte_red_tls.html"),
) -> Path:
    """Genera el reporte de auditoría de red y TLS en HTML oscuro autocontenido."""
    meta = report["metadata"]
    risk = report["risk_summary"]
    port_audit = report["port_audit"]
    tls_audit = report["tls_audit"]
    loopback_scan = report.get("loopback_scan")

    total_crit = (
        port_audit["severity_counts"]["CRÍTICA"]
        + tls_audit["severity_counts"]["CRÍTICA"]
    )
    total_alta = (
        port_audit["severity_counts"]["ALTA"]
        + tls_audit["severity_counts"]["ALTA"]
    )
    total_media = (
        port_audit["severity_counts"]["MEDIA"]
        + tls_audit["severity_counts"]["MEDIA"]
    )
    total_baja = port_audit["severity_counts"]["BAJA"]
    total_items = max(1, total_crit + total_alta + total_media + total_baja)

    pct_crit = round((total_crit / total_items) * 100, 1)
    pct_alta = round((total_alta / total_items) * 100, 1)
    pct_media = round((total_media / total_items) * 100, 1)
    pct_baja = round((total_baja / total_items) * 100, 1)

    # Tabla 1: Resumen consolidado por microservicio
    ports_by_ep = port_audit.get("per_endpoint", {})
    ep_rows: list[str] = []
    for ep in tls_audit.get("endpoints", []):
        name = ep["endpoint"]
        ep_ports = ports_by_ep.get(name, [])
        ports_str = ", ".join(f"{p['port']}/{p['service']}" for p in ep_ports) or "—"
        ep_risk = risk["per_endpoint_risk"].get(name, 0)
        days = ep["days_to_expiry"]
        days_text = f"{days} d ({ep['expiry_status']})" if days < 0 else f"+{days} d ({ep['expiry_status']})"
        ep_rows.append(
            f"""
            <tr>
              <td><strong>{html.escape(name)}</strong><br><span class="muted"><code>{html.escape(ep['host'])}</code></span></td>
              <td>{html.escape(ep['environment'])}</td>
              <td><code>{html.escape(ports_str)}</code></td>
              <td><code>{html.escape(ep['protocol'])}</code><br><span class="muted">{html.escape(ep['key_algorithm'])}-{ep['key_size']}</span></td>
              <td>{_badge(ep['grade'], GRADE_BADGE_CLASS)}</td>
              <td>{html.escape(days_text)}</td>
              <td><strong>{ep_risk} / 100</strong></td>
            </tr>
            """
        )

    # Tabla 2: Auditoría de puertos y servicios
    port_rows: list[str] = []
    for item in port_audit.get("findings", []):
        banner_html = (
            f"<code>{html.escape(item['banner'])}</code>"
            if item["banner"]
            else '<span class="muted">(sin banner)</span>'
        )
        if item.get("banner_leak"):
            banner_html += '<br><span class="muted">Divulga versión/estado</span>'
        port_rows.append(
            f"""
            <tr>
              <td>{_badge(item['severity'])}</td>
              <td><strong>{html.escape(item['endpoint'])}</strong><br><span class="muted">{html.escape(item['exposure'])}</span></td>
              <td><code>{item['port']}/tcp</code> — {html.escape(item['service'])}</td>
              <td>{banner_html}</td>
              <td>{html.escape(item['rationale'])}</td>
              <td>{html.escape(item['remediation'])}</td>
            </tr>
            """
        )

    # Tabla 3: Hallazgos TLS y X.509
    tls_rows: list[str] = []
    for item in tls_audit.get("findings", []):
        tls_rows.append(
            f"""
            <tr>
              <td>{_badge(item['severity'])}</td>
              <td><strong>{html.escape(item['endpoint'])}</strong><br><span class="muted"><code>{html.escape(item['host'])}</code></span></td>
              <td>{html.escape(item['category'])}</td>
              <td><strong>{html.escape(item['title'])}</strong></td>
              <td><code>{html.escape(item['evidence'])}</code></td>
              <td>{html.escape(item['remediation'])}</td>
            </tr>
            """
        )

    # Sección opcional: resultados del escaneo real en loopback
    loopback_section = ""
    if loopback_scan:
        lb_rows = []
        for item in loopback_scan.get("open_ports", []):
            lb_rows.append(
                f"""
                <tr>
                  <td>{_badge(item['severity'])}</td>
                  <td><code>{html.escape(item['host'])}:{item['port']}</code></td>
                  <td>{html.escape(item['service'])}</td>
                  <td><code>{html.escape(item['banner'] or '(sin banner)')}</code></td>
                  <td>{html.escape(item['remediation'])}</td>
                </tr>
                """
            )
        lb_body = (
            "".join(lb_rows)
            if lb_rows
            else '<tr><td colspan="5" class="muted">No se detectaron puertos TCP abiertos en el rango consultado sobre loopback.</td></tr>'
        )
        loopback_section = f"""
        <section class="card">
          <h2>4. Escaneo Activo Seguro en Loopback (<code>{html.escape(loopback_scan['target'])}</code>)</h2>
          <p class="muted">
            Puertos sondeados: <code>{html.escape(', '.join(map(str, loopback_scan['ports_scanned'])))}</code> ·
            Abiertos: <strong>{loopback_scan['open_count']}</strong> ·
            Cerrados: <strong>{loopback_scan['closed_count']}</strong> ·
            Tiempo: <strong>{loopback_scan['duration_ms']} ms</strong>
          </p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severidad</th>
                  <th>Objetivo Loopback</th>
                  <th>Servicio</th>
                  <th>Banner</th>
                  <th>Remediación</th>
                </tr>
              </thead>
              <tbody>{lb_body}</tbody>
            </table>
          </div>
        </section>
        """

    cert_health = tls_audit["certificate_health"]
    risk_level = risk["risk_level"]
    risk_color = {
        "CRÍTICO": "#ef4444",
        "ALTO": "#f59e0b",
        "MODERADO": "#38bdf8",
        "BAJO": "#10b981",
    }.get(risk_level, "#38bdf8")

    document = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte de Auditoría de Red y TLS — {html.escape(meta['organization'])}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --critica: #ef4444;
      --alta: #f59e0b;
      --media: #38bdf8;
      --baja: #10b981;
      --optima: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 22px 24px;
      background: linear-gradient(135deg, #111827 0%, #1e293b 100%);
      border: 1px solid var(--border);
      border-radius: 12px;
      margin-bottom: 22px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.55rem; }}
    h2 {{ margin: 0 0 14px; font-size: 1.15rem; color: #f8fafc; }}
    .subtitle {{ color: var(--muted); font-size: 0.92rem; margin: 0; }}
    .pill-guardrail {{
      display: inline-block;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      background: rgba(16, 185, 129, 0.16);
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.45);
      margin-bottom: 8px;
    }}
    .score-box {{
      text-align: right;
      min-width: 210px;
      padding: 12px 16px;
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid var(--border);
      border-radius: 10px;
    }}
    .score-value {{
      font-size: 2rem;
      font-weight: 800;
      color: {risk_color};
      line-height: 1.1;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val {{ font-size: 1.65rem; font-weight: 800; margin-top: 4px; }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      margin-bottom: 22px;
    }}
    .bar-track {{
      display: flex;
      height: 14px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--surface-alt);
      margin: 10px 0 8px;
    }}
    .seg-crit {{ background: var(--critica); width: {pct_crit}%; }}
    .seg-alta {{ background: var(--alta); width: {pct_alta}%; }}
    .seg-media {{ background: var(--media); width: {pct_media}%; }}
    .seg-baja {{ background: var(--baja); width: {pct_baja}%; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: var(--surface-alt);
      color: #cbd5e1;
      font-weight: 700;
      white-space: nowrap;
    }}
    tr:hover td {{ background: rgba(30, 41, 59, 0.45); }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: rgba(15, 23, 42, 0.85);
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 0.83rem;
      color: #93c5fd;
    }}
    .muted {{ color: var(--muted); font-size: 0.82rem; }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }}
    .badge-critica {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); }}
    .badge-alta {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.5); }}
    .badge-media {{ background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.5); }}
    .badge-baja {{ background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.5); }}
    .badge-optima {{ background: rgba(34, 197, 94, 0.22); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.55); }}
    footer {{
      text-align: center;
      color: var(--muted);
      font-size: 0.82rem;
      padding: 14px 8px;
      border-top: 1px solid var(--border);
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="pill-guardrail">DEFENSIVE BLUE TEAM · SOLO LOOPBACK Y FLOTA SINTÉTICA</div>
        <h1>Auditoría de Red, Puertos TCP y Postura TLS / X.509</h1>
        <p class="subtitle">
          Organización: <strong>{html.escape(meta['organization'])}</strong> ·
          Fecha de referencia: <code>{html.escape(meta['reference_date'])}</code>
        </p>
      </div>
      <div class="score-box">
        <div class="kpi-label">Índice de Riesgo Red &amp; TLS</div>
        <div class="score-value">{risk['risk_score']} / 100</div>
        <div class="muted">Nivel: <strong>{html.escape(risk_level)}</strong> · Postura: {risk['security_posture_score']}%</div>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Microservicios Auditados</div>
        <div class="kpi-val">{tls_audit['total_endpoints']}</div>
        <div class="muted">{risk['endpoints_with_critical']} con hallazgos críticos</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Hallazgos Críticos</div>
        <div class="kpi-val" style="color: var(--critica);">{total_crit}</div>
        <div class="muted">Puertos: {port_audit['severity_counts']['CRÍTICA']} · TLS: {tls_audit['severity_counts']['CRÍTICA']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Hallazgos Altos</div>
        <div class="kpi-val" style="color: var(--alta);">{total_alta}</div>
        <div class="muted">Puertos: {port_audit['severity_counts']['ALTA']} · TLS: {tls_audit['severity_counts']['ALTA']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Puertos Expuestos (Alto/Crítico)</div>
        <div class="kpi-val">{port_audit['high_or_critical_ports']} / {port_audit['total_open_ports']}</div>
        <div class="muted">Divulgación de banner: {port_audit['banner_disclosure_count']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Certificados Críticos / &lt;30d</div>
        <div class="kpi-val" style="color: var(--critica);">{cert_health['expired'] + cert_health['expiring_lt_30d']}</div>
        <div class="muted">Vencidos: {cert_health['expired']} · &lt;30d: {cert_health['expiring_lt_30d']} · 30–60d: {cert_health['expiring_30_to_60d']}</div>
      </div>
    </div>

    <section class="card">
      <h2>Distribución Global de Severidad (Puertos + TLS/X.509)</h2>
      <div class="bar-track" aria-label="Distribución de severidad">
        <div class="seg-crit" title="CRÍTICA: {total_crit}"></div>
        <div class="seg-alta" title="ALTA: {total_alta}"></div>
        <div class="seg-media" title="MEDIA: {total_media}"></div>
        <div class="seg-baja" title="BAJA: {total_baja}"></div>
      </div>
      <p class="muted">
        CRÍTICA: <strong>{total_crit}</strong> ({pct_crit}%) ·
        ALTA: <strong>{total_alta}</strong> ({pct_alta}%) ·
        MEDIA: <strong>{total_media}</strong> ({pct_media}%) ·
        BAJA (servicios cifrados base): <strong>{total_baja}</strong> ({pct_baja}%)
      </p>
    </section>

    <section class="card">
      <h2>1. Resumen Consolidado por Microservicio</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Microservicio / Host</th>
              <th>Entorno</th>
              <th>Puertos Abiertos</th>
              <th>TLS / Llave</th>
              <th>Grado TLS</th>
              <th>Expiración X.509</th>
              <th>Riesgo Endpoint</th>
            </tr>
          </thead>
          <tbody>
            {"".join(ep_rows)}
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>2. Auditoría de Puertos TCP y Servicios Expuestos</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Severidad</th>
              <th>Endpoint / Exposición</th>
              <th>Puerto / Servicio</th>
              <th>Banner Observado</th>
              <th>Riesgo Identificado</th>
              <th>Remediación Recomendada</th>
            </tr>
          </thead>
          <tbody>
            {"".join(port_rows)}
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>3. Hallazgos de Configuración TLS y Certificados X.509</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Severidad</th>
              <th>Endpoint</th>
              <th>Categoría</th>
              <th>Hallazgo</th>
              <th>Evidencia Técnica</th>
              <th>Remediación Recomendada</th>
            </tr>
          </thead>
          <tbody>
            {"".join(tls_rows)}
          </tbody>
        </table>
      </div>
    </section>

    {loopback_section}

    <footer>
      Aviso Ético: Herramienta estrictamente defensiva y educativa (Blue Team). El escaneo activo TCP
      está restringido a direcciones loopback (<code>127.0.0.1</code>, <code>::1</code>, <code>localhost</code>)
      mediante guardrails en código. La flota auditada corresponde a activos sintéticos ficticios
      (<code>*.caribedigital.local</code>).
    </footer>
  </div>
</body>
</html>
"""

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(document, encoding="utf-8")
    return target
