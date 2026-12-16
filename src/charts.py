"""Generación de 3 gráficos PNG en modo oscuro para auditoría de red y TLS."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

from src.risk_catalog import SEVERITY_ORDER, SEVERITY_RISK_WEIGHTS

# Paleta de colores estilo consola Blue Team (modo oscuro)
BG_COLOR = "#0F172A"
PANEL_COLOR = "#1E293B"
TEXT_COLOR = "#E2E8F0"
MUTED_TEXT = "#94A3B8"
GRID_COLOR = "#334155"

SEVERITY_COLORS = {
    "CRÍTICA": "#EF4444",
    "ALTA": "#F59E0B",
    "MEDIA": "#38BDF8",
    "BAJA": "#10B981",
}

PROTOCOL_COLORS = {
    "TLSv1.3": "#10B981",
    "TLSv1.2": "#38BDF8",
    "TLSv1.1": "#EF4444",
    "TLSv1.0": "#EF4444",
    "SSLv3": "#DC2626",
    "NONE": "#DC2626",
}


def _style_axes(ax: plt.Axes, grid_axis: str = "x") -> None:
    """Aplica estilo visual oscuro coherente a los ejes Matplotlib."""
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=9.5)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(axis=grid_axis, color=GRID_COLOR, linestyle="--", alpha=0.5, zorder=0)


def generate_charts(
    report: dict[str, Any],
    output_dir: Path | str = Path("docs/img"),
) -> list[Path]:
    """Genera los 3 gráficos PNG del auditor de red y TLS."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    port_audit = report["port_audit"]
    tls_audit = report["tls_audit"]
    risk_summary = report["risk_summary"]

    # ------------------------------------------------------------------
    # 1. Riesgo de servicios y puertos expuestos
    # ------------------------------------------------------------------
    services = port_audit.get("services_summary", [])
    # Invertimos para que los de severidad CRÍTICA queden arriba en barh
    ordered = list(reversed(services))
    labels = [f"{s['service']} ({s['port']}/tcp)" for s in ordered]
    weights = [SEVERITY_RISK_WEIGHTS[s["severity"]] for s in ordered]
    colors = [SEVERITY_COLORS[s["severity"]] for s in ordered]

    fig, ax = plt.subplots(figsize=(10.6, 5.4), facecolor=BG_COLOR)
    _style_axes(ax, grid_axis="x")
    bars = ax.barh(labels, weights, color=colors, height=0.6, zorder=3)
    ax.set_xlim(0, 62)
    ax.set_xlabel(
        "Peso de riesgo por exposición (escala Blue Team)",
        color=TEXT_COLOR,
        fontsize=10,
        labelpad=8,
    )
    ax.set_title(
        "Exposición de Servicios y Puertos TCP — Clasificación de Riesgo",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, svc in zip(bars, ordered):
        host_word = "host" if svc["count"] == 1 else "hosts"
        enc_label = "cifrado" if svc["encrypted"] else "texto claro / sin TLS"
        annotation = f" {svc['severity']}  ·  {svc['count']} {host_word} ({enc_label})"
        ax.text(
            bar.get_width() + 0.8,
            bar.get_y() + bar.get_height() / 2,
            annotation,
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=8.8,
            fontweight="bold",
        )

    legend_handles = [
        mpatches.Patch(color=SEVERITY_COLORS[sev], label=sev)
        for sev in ("CRÍTICA", "ALTA", "MEDIA", "BAJA")
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower right",
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.5,
        title="Severidad",
        title_fontsize=8.5,
    )
    ax.get_legend().get_title().set_color(MUTED_TEXT)

    fig.text(
        0.99,
        0.01,
        f"Flota sintética: {port_audit['total_endpoints']} servicios · "
        f"{port_audit['total_open_ports']} puertos abiertos · "
        f"Risk Score Global: {risk_summary['risk_score']}/100 ({risk_summary['risk_level']})",
        ha="right",
        color=MUTED_TEXT,
        fontsize=8.5,
    )
    fig.tight_layout(rect=[0, 0.04, 1, 1])
    path_1 = out_dir / "01_riesgo_servicios_puertos.png"
    fig.savefig(path_1, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated.append(path_1)

    # ------------------------------------------------------------------
    # 2. Postura TLS por versión de protocolo y hallazgos por categoría
    # ------------------------------------------------------------------
    fig, (ax_left, ax_right) = plt.subplots(
        1, 2, figsize=(11.6, 5.0), facecolor=BG_COLOR
    )

    # Panel izquierdo: distribución de versiones TLS
    proto_order = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"]
    proto_counts_map = tls_audit.get("protocol_counts", {})
    extra_protos = [p for p in proto_counts_map if p not in proto_order]
    protos = proto_order + extra_protos
    p_values = [proto_counts_map.get(p, 0) for p in protos]
    p_colors = [PROTOCOL_COLORS.get(p, "#94A3B8") for p in protos]
    p_status = {
        "TLSv1.3": "ÓPTIMA",
        "TLSv1.2": "OK",
        "TLSv1.1": "DEPRECADO",
        "TLSv1.0": "DEPRECADO",
    }

    _style_axes(ax_left, grid_axis="y")
    p_bars = ax_left.bar(protos, p_values, color=p_colors, width=0.55, zorder=3)
    max_p = max(p_values) if p_values else 4
    ax_left.set_ylim(0, max_p + 1.5)
    ax_left.set_ylabel("Cantidad de endpoints", color=TEXT_COLOR, fontsize=9.5)
    ax_left.set_title(
        "Endpoints por Versión de Protocolo TLS",
        color=TEXT_COLOR,
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )

    for bar, proto, val in zip(p_bars, protos, p_values):
        tag = p_status.get(proto, "")
        ax_left.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.12,
            f"{val}\n({tag})" if tag else str(val),
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=8.5,
            fontweight="bold",
        )

    # Panel derecho: hallazgos TLS/X.509 por categoría
    findings = tls_audit.get("findings", [])
    cat_counts: dict[str, int] = {}
    cat_max_sev: dict[str, str] = {}
    for f in findings:
        cat = f["category"]
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        sev = f["severity"]
        if cat not in cat_max_sev or SEVERITY_ORDER[sev] < SEVERITY_ORDER[cat_max_sev[cat]]:
            cat_max_sev[cat] = sev

    cats_sorted = sorted(cat_counts.keys(), key=lambda c: (cat_counts[c], c))
    c_values = [cat_counts[c] for c in cats_sorted]
    c_colors = [SEVERITY_COLORS[cat_max_sev[c]] for c in cats_sorted]

    _style_axes(ax_right, grid_axis="x")
    c_bars = ax_right.barh(cats_sorted, c_values, color=c_colors, height=0.55, zorder=3)
    max_c = max(c_values) if c_values else 4
    ax_right.set_xlim(0, max_c + 2.2)
    ax_right.set_xlabel("Hallazgos detectados", color=TEXT_COLOR, fontsize=9.5)
    ax_right.set_title(
        "Hallazgos TLS / X.509 por Categoría",
        color=TEXT_COLOR,
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )

    for bar, cat, val in zip(c_bars, cats_sorted, c_values):
        ax_right.text(
            val + 0.12,
            bar.get_y() + bar.get_height() / 2,
            f"{val} ({cat_max_sev[cat]})",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=8.5,
            fontweight="bold",
        )

    fig.suptitle(
        "Postura Criptográfica TLS y Brechas de Configuración",
        color=TEXT_COLOR,
        fontsize=13.5,
        fontweight="bold",
        y=0.98,
    )
    fig.text(
        0.99,
        0.01,
        f"Total hallazgos TLS/X.509: {tls_audit['total_findings']} "
        f"(CRÍTICA: {tls_audit['severity_counts']['CRÍTICA']} · "
        f"ALTA: {tls_audit['severity_counts']['ALTA']} · "
        f"MEDIA: {tls_audit['severity_counts']['MEDIA']})",
        ha="right",
        color=MUTED_TEXT,
        fontsize=8.5,
    )
    fig.tight_layout(rect=[0, 0.04, 1, 0.93])
    path_2 = out_dir / "02_postura_tls_protocolos.png"
    fig.savefig(path_2, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated.append(path_2)

    # ------------------------------------------------------------------
    # 3. Ventana de expiración de certificados X.509
    # ------------------------------------------------------------------
    endpoints_sorted = sorted(
        tls_audit.get("endpoints", []),
        key=lambda ep: ep["days_to_expiry"],
        reverse=True,
    )
    ep_labels = [ep["endpoint"] for ep in endpoints_sorted]
    days_vals = [ep["days_to_expiry"] for ep in endpoints_sorted]

    def _expiry_color(days: int) -> str:
        if days < 0:
            return SEVERITY_COLORS["CRÍTICA"]
        if days < 30:
            return SEVERITY_COLORS["ALTA"]
        if days < 60:
            return SEVERITY_COLORS["MEDIA"]
        return SEVERITY_COLORS["BAJA"]

    ep_colors = [_expiry_color(d) for d in days_vals]

    fig, ax = plt.subplots(figsize=(10.8, 5.5), facecolor=BG_COLOR)
    _style_axes(ax, grid_axis="x")
    bars = ax.barh(ep_labels, days_vals, color=ep_colors, height=0.58, zorder=3)

    min_d = min(days_vals) if days_vals else -30
    max_d = max(days_vals) if days_vals else 180
    ax.set_xlim(min(min_d - 75, -110), max(max_d + 95, 295))

    # Líneas de umbral de expiración con leyenda clara
    ax.axvline(0, color="#EF4444", linewidth=1.5, linestyle="-", zorder=4, label="0 días — Vencido (CRÍTICA)")
    ax.axvline(30, color="#F59E0B", linewidth=1.2, linestyle="--", alpha=0.9, zorder=2, label="30 días — Urgente (ALTA)")
    ax.axvline(60, color="#38BDF8", linewidth=1.2, linestyle=":", alpha=0.9, zorder=2, label="60 días — Preventivo (MEDIA)")

    label_bbox = dict(facecolor=PANEL_COLOR, edgecolor="none", alpha=0.85, pad=1.5)
    for bar, ep, d in zip(bars, endpoints_sorted, days_vals):
        y_mid = bar.get_y() + bar.get_height() / 2
        if d < 0:
            ax.text(
                d - 4,
                y_mid,
                f"{d} d (VENCIDO)",
                va="center",
                ha="right",
                color="#FCA5A5",
                fontsize=8.6,
                fontweight="bold",
                bbox=label_bbox,
                zorder=5,
            )
        else:
            suffix = "URGENTE" if d < 30 else ("PREVENTIVO" if d < 60 else "VIGENTE")
            ax.text(
                d + 5,
                y_mid,
                f"+{d} d ({suffix} · {ep['grade']})",
                va="center",
                ha="left",
                color=TEXT_COLOR,
                fontsize=8.6,
                fontweight="bold",
                bbox=label_bbox,
                zorder=5,
            )

    ax.legend(
        loc="upper right",
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.4,
        title="Umbrales de Renovación",
        title_fontsize=8.4,
    )
    ax.get_legend().get_title().set_color(MUTED_TEXT)

    ax.set_xlabel(
        f"Días restantes hasta expiración (fecha base: {tls_audit['reference_date']})",
        color=TEXT_COLOR,
        fontsize=10,
        labelpad=8,
    )
    ax.set_title(
        "Ciclo de Vida y Expiración de Certificados X.509 por Microservicio",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=16,
    )

    health = tls_audit["certificate_health"]
    fig.text(
        0.99,
        0.01,
        f"Vencidos: {health['expired']} · <30 días: {health['expiring_lt_30d']} · "
        f"30–60 días: {health['expiring_30_to_60d']} · Vigentes (>=60d): {health['healthy_ge_60d']}",
        ha="right",
        color=MUTED_TEXT,
        fontsize=8.5,
    )
    fig.tight_layout(rect=[0, 0.04, 1, 1])
    path_3 = out_dir / "03_expiracion_certificados.png"
    fig.savefig(path_3, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    generated.append(path_3)

    return generated
