# Auditor Defensivo de Red, Puertos TCP y Postura TLS / X.509

[![CI](https://github.com/codeuserbelike/escaner-red-auditoria-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/escaner-red-auditoria-tls/actions/workflows/ci.yml)

Herramienta ligera de ciberseguridad **Blue Team / DevSecOps** en Python (100% biblioteca estándar para el motor de auditoría) orientada a evaluar dos vectores críticos en arquitecturas bancarias y de microservicios: **exposición innecesaria de puertos TCP** y **debilidades en configuración TLS y certificados X.509**.

Diseñada con **guardrails defensivos estrictos (*Secure by Default*)**: todo sondeo activo de red está bloqueado por código a direcciones **loopback** (`127.0.0.1`, `::1`, `localhost`), mientras que la auditoría de flotas completas corre en modo offline reproducible sobre inventario sintético.

---

## Arquitectura del Auditor Defensivo

```mermaid
flowchart LR
    A["CLI main.py\n(Flota Sintética o --localhost-ports)"] --> B["Guardrail Loopback\n(src/guardrails.py)"]
    B -->|"Solo 127.0.0.1 / ::1 / localhost"| C["Escáner Concurrente TCP\n(src/port_scanner.py)"]
    A --> D["Flota Bancaria Sintética\n8 Microservicios (src/sample_fleet.py)"]
    D --> C
    C --> E["Catálogo de Riesgo de Puertos\n(src/risk_catalog.py)"]
    D --> F["Auditor TLS y X.509\n(src/tls_auditor.py)"]
    E --> G["Cálculo de Risk Score\n0–100"]
    F --> G
    G --> H["Resumen JSON\nreports/resumen_red_tls.json"]
    G --> I["Gráficos PNG Modo Oscuro\ndocs/img/"]
    G --> J["Reporte HTML Autocontenido\noutput/reporte_red_tls.html"]
```

---

## Capacidades Principales

1. **Guardrail Ético de Loopback (`src/guardrails.py`):** valida con `ipaddress.ip_address(ip).is_loopback` antes de abrir cualquier socket; rechaza con `ValueError` cualquier IP externa (`8.8.8.8`, `192.168.1.1`) o dominio externo sin siquiera realizar consultas DNS.
2. **Auditor Concurrente de Puertos y Banners (`src/port_scanner.py` + `src/risk_catalog.py`):**
   - Sondeo concurrente en `localhost` con `socket` + `ThreadPoolExecutor`, timeout estricto y *banner grabbing* ligero.
   - Clasificación contra catálogo bancario de exposición (`Telnet 23` / `FTP 21` = `CRÍTICA`; `HTTP 80`, `Redis 6379`, `PostgreSQL 5432`, `MySQL 3306`, `MongoDB 27017` = `ALTA`; `SSH 22` = `MEDIA`; `HTTPS 443` = `BAJA`) y detección de divulgación de versión en banners.
   - Modo de inventario offline (`audit_service_inventory`) para reportes deterministas y pruebas CI sin tráfico externo.
3. **Auditor de Configuración TLS y Certificados X.509 (`src/tls_auditor.py`):**
   - Evalúa versión de protocolo (`TLSv1.0`/`TLSv1.1` = `CRÍTICA`, `TLSv1.2` = `OK`, `TLSv1.3` = `ÓPTIMA`), fortaleza de *cipher suites* (`RC4`, `3DES`, `NULL`, `EXPORT`, `CBC-SHA1`), tamaño de clave (`RSA < 2048` = `CRÍTICA`), firma digital (`SHA-1`/`MD5` = `CRÍTICA`), ventana de expiración (`vencido` = `CRÍTICA`, `< 30 días` = `ALTA`, `< 60 días` = `MEDIA`), certificados autofirmados y coincidencia de hostname con **SAN**.
4. **Score de Riesgo Consolidado (0–100) y Reportes (`src/charts.py`, `src/html_report.py`):** genera 3 gráficos PNG en modo oscuro, un reporte HTML autocontenido (`output/reporte_red_tls.html`) y salida JSON estructurada (`reports/resumen_red_tls.json`).

---

## Resultados Reales de la Auditoría (Flota Bancaria Sintética)

Al auditar los **8 microservicios ficticios** de **`Banco Caribe Digital`** (`*.caribedigital.local`, fecha base reproducible `2026-06-15`), el motor calculó un **Índice de Riesgo de Red y TLS de `61.9 / 100` (Nivel `ALTO` | Postura `38.1%`)**, identificando **16 puertos abiertos** (`2 CRÍTICOS`, `5 ALTOS`, `2 MEDIOS`, `7 BAJOS`) y **15 hallazgos TLS/X.509** (`8 CRÍTICOS`, `6 ALTOS`, `1 MEDIO`):

| Microservicio | Entorno | Puertos Expuestos | TLS / Llave | Grado TLS | Expiración X.509 | Riesgo Endpoint | Hallazgos Clave |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `legacy-payment-switch` | Producción (Legado) | `443`, **`23/Telnet`**, **`21/FTP`** | `TLSv1.0` / `RSA-1024` | **F** | `-14 d` (Vencido) | **100 / 100** | Telnet + FTP, TLS 1.0, 3DES, RSA-1024, SHA-1, vencido |
| `staging-db-cluster` | Staging | **`5432/PG`**, **`6379/Redis`**, **`3306/MySQL`** | `TLSv1.2` / `RSA-2048` | **F** | `-42 d` (Vencido) | **100 / 100** | 3 DBs/caché expuestas (Redis NOAUTH), RC4, autofirmado y vencido |
| `internal-admin-portal` | Producción (Interna) | `443`, `22/SSH` | `TLSv1.1` / `RSA-2048` | **F** | `+12 d` (Urgente) | **100 / 100** | TLS 1.1 deprecado, CBC-SHA1, autofirmado, SAN mismatch, <30d |
| `mobile-bff-service` | Producción (DMZ) | `443`, **`80/HTTP`** | `TLSv1.2` / `RSA-2048` | **B** | `+48 d` (Preventivo) | **32 / 100** | HTTP 80 sin cifrar + renovación preventiva (<60d) |
| `auth-oauth-service` | Producción (DMZ) | `443` | `TLSv1.2` / `RSA-2048` | **C** | `+22 d` (Urgente) | **22 / 100** | Certificado próximo a vencer (<30 días) |
| `reporting-analytics-api` | Producción (Interna) | `443`, **`27017/MongoDB`** | `TLSv1.2` / `ECDSA-256` | **A** | `+88 d` (Vigente) | **22 / 100** | TLS sano, pero MongoDB 27017 expuesto en red |
| `core-banking-api` | Producción (Interna) | `443`, `22/SSH` | `TLSv1.3` / `RSA-4096` | **A+** | `+145 d` (Vigente) | **12 / 100** | TLS óptimo; restringir SSH solo a red bastion |
| `api-gateway-prod` | Producción (DMZ) | `443` | `TLSv1.3` / `ECDSA-384` | **A+** | `+210 d` (Vigente) | **2 / 100** | Línea base segura (sin hallazgos de riesgo) |

---

## Visualizaciones de Auditoría

### 1. Clasificación de Riesgo por Servicio y Puerto TCP
![Riesgo de servicios y puertos TCP](docs/img/01_riesgo_servicios_puertos.png)

### 2. Postura Criptográfica TLS y Brechas por Categoría
![Postura TLS y hallazgos por categoría](docs/img/02_postura_tls_protocolos.png)

### 3. Ciclo de Vida y Expiración de Certificados X.509
![Expiración de certificados X.509](docs/img/03_expiracion_certificados.png)

---

## Estructura del Proyecto

```text
escaner-red-auditoria-tls/
├── .github/workflows/ci.yml      # Pipeline de CI con pytest en Python 3.14
├── docs/img/                     # 3 gráficos PNG en modo oscuro
├── reports/
│   └── resumen_red_tls.json      # Salida estructurada JSON para SIEM/SOAR
├── src/
│   ├── guardrails.py             # Bloqueo estricto a direcciones loopback
│   ├── risk_catalog.py           # Catálogo bancario de severidad por puerto
│   ├── port_scanner.py           # Escáner concurrente local + auditor offline
│   ├── tls_auditor.py            # Motor de reglas TLS/X.509 y Risk Score (0–100)
│   ├── sample_fleet.py           # Flota sintética reproducible de 8 microservicios
│   ├── charts.py                 # Visualizaciones PNG estilo consola Blue Team
│   └── html_report.py            # Reporte ejecutivo HTML oscuro autocontenido
├── tests/
│   └── test_scanner.py           # 6 pruebas unitarias con pytest (incluye socket loopback real)
├── main.py                       # Punto de entrada CLI (--localhost-ports opcional)
├── GUIA_APRENDIZAJE.md           # Guía técnica de estudio y 9 Q&A de entrevista
├── requirements.txt              # Solo matplotlib y pytest (motor 100% stdlib)
└── LICENSE                       # MIT (2026 Orlando Mo Chen)
```

---

## Cómo Ejecutarlo

```bash
# 1. Crear y activar entorno virtual
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# 2. Instalar dependencias (solo matplotlib y pytest)
pip install -r requirements.txt

# 3. Ejecutar la auditoría completa sobre la flota bancaria sintética
python main.py

# 4. (Opcional) Agregar escaneo TCP concurrente seguro en localhost
python main.py --localhost-ports 8000,8080

# 5. Comprobar el guardrail defensivo (rechaza IPs externas con código de salida 2)
python main.py --host 8.8.8.8 --localhost-ports 80

# 6. Ejecutar la suite de pruebas unitarias
python -m pytest -v
```

Al terminar, abre `output/reporte_red_tls.html` en tu navegador para explorar el tablero ejecutivo en modo oscuro y revisa [`GUIA_APRENDIZAJE.md`](GUIA_APRENDIZAJE.md) para profundizar en los conceptos técnicos y preguntas de entrevista.

---

## Aviso Ético y Alcance Defensivo (Solo Loopback)

Este proyecto es **estrictamente educativo y defensivo (Blue Team)**. No escanea redes, servidores ni dominios externos bajo ninguna circunstancia:

- Todo sondeo activo TCP está limitado por código en [`src/guardrails.py`](src/guardrails.py) exclusivamente a direcciones **loopback** (`127.0.0.1`, `::1`, `localhost`).
- La auditoría demostrativa opera sobre **datos 100% sintéticos** de microservicios ficticios (`*.caribedigital.local`) sin emitir tráfico hacia infraestructura real.
- Nunca utilices herramientas de escaneo de red sobre sistemas de terceros sin autorización previa y escrita.
