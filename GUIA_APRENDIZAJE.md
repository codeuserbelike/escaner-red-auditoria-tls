# Guía de Aprendizaje: Auditoría de Red, Puertos TCP y Seguridad TLS/X.509

Esta guía resume los fundamentos técnicos de redes, criptografía aplicada y diseño defensivo detrás de **`escaner-red-auditoria-tls`**, junto con **9 preguntas y respuestas clave** para entrevistas técnicas de Ciberseguridad (Blue Team / AppSec / DevSecOps) e Ingeniería de Sistemas.

---

## 1. TCP 3-Way Handshake, Estados de Puerto y Banner Grabbing

### El apretón de manos TCP (3-Way Handshake)
Cuando un cliente intenta conectarse a un puerto TCP (`socket.connect_ex` en `src/port_scanner.py`), el sistema operativo ejecuta un intercambio de tres mensajes:

1. **`SYN` (Cliente → Servidor):** el cliente solicita abrir una conexión proponiendo un número de secuencia inicial.
2. **`SYN-ACK` (Servidor → Cliente):** si hay un proceso escuchando en ese puerto, el servidor acepta y responde con su propio número de secuencia.
3. **`ACK` (Cliente → Servidor):** el cliente confirma y la conexión pasa al estado `ESTABLISHED`.

### Interpretación defensiva de estados de puerto
- **Abierto (`open`):** el servidor responde `SYN-ACK` (`connect_ex` retorna `0`). Existe un servicio escuchando activamente.
- **Cerrado (`closed`):** el host está accesible, pero ningún proceso escucha en ese puerto; el kernel responde con un paquete `RST` (*Reset*, `ECONNREFUSED`).
- **Filtrado (`filtered`):** un firewall descarta silenciosamente (`DROP`) el `SYN` y no llega respuesta antes del `timeout`.

### ¿Qué es el Banner Grabbing y por qué importa en Blue Team?
Al abrir una conexión TCP, muchos servicios anuncian inmediatamente una línea de bienvenida (*banner*), por ejemplo `OpenSSH_8.9p1` o `vsFTPd 2.3.4`, o devuelven la cabecera HTTP `Server: Apache/2.2.34`.
- **Riesgo:** facilita el *fingerprinting* (identificar software y versión exacta para buscar CVEs públicos como vulnerabilidades en versiones antiguas de Apache o OpenSSH).
- **Mitigación:** deshabilitar divulgación de versiones (`server_tokens off;` en Nginx, `ServerTokens Prod` en Apache) y cerrar servicios innecesarios.

---

## 2. Concurrencia en Python con `ThreadPoolExecutor`

Escanear puertos secuencialmente es lento porque cada puerto cerrado o filtrado obliga a esperar respuestas de red o timeouts. En `src/port_scanner.py` usamos `concurrent.futures.ThreadPoolExecutor`:

- **¿Por qué hilos y no procesos?** El escaneo de puertos es una carga **I/O-bound** (el programa pasa la mayor parte del tiempo esperando al kernel y a la red, no calculando en CPU).
- **El GIL no frena sockets:** en CPython, el *Global Interpreter Lock (GIL)* se libera automáticamente durante llamadas bloqueantes de red (`connect_ex`, `recv`, `sendall`), permitiendo que múltiples hilos esperen en paralelo con muy bajo consumo de memoria.
- **Buenas prácticas aplicadas:**
  - `timeout` estricto por socket para evitar hilos colgados indefinidamente.
  - `max_workers` acotado (`min(max_workers, len(port_list))`) para no agotar descriptores de archivo (*file descriptors*).
  - Cierre determinista de sockets con `with socket.socket(...) as sock:`.

---

## 3. Handshake TLS 1.2 vs TLS 1.3

**TLS (Transport Layer Security)** protege la confidencialidad, integridad y autenticidad del tráfico en tránsito (HTTPS, SMTPS, bases de datos con TLS, etc.).

| Característica | TLS 1.2 (RFC 5246) | TLS 1.3 (RFC 8446) |
| :--- | :--- | :--- |
| **Latencia de handshake** | **2-RTT** (dos viajes de ida y vuelta antes de enviar datos) | **1-RTT** (más rápido; el cliente envía su *key share* desde el primer `ClientHello`) |
| **Perfect Forward Secrecy (PFS)** | Opcional (aún permite intercambio RSA estático si está mal configurado) | **Obligatorio** (siempre usa Diffie-Hellman efímero `ECDHE` / `DHE`) |
| **Cifrados permitidos** | Mezcla suites seguras (GCM) con legacy débiles (CBC, RC4, 3DES) | Solo **5 suites AEAD** modernas (`AES-GCM`, `ChaCha20-Poly1305`) |
| **Privacidad del certificado** | El certificado del servidor viaja en texto claro | El certificado viaja **cifrado** dentro del handshake |
| **Compresión / Renegociación** | Fuentes históricas de ataques (CRIME, BREACH) | Eliminadas del protocolo |

### ¿Por qué `TLSv1.0` y `TLSv1.1` son hallazgos `CRÍTICA`?
Ambos fueron deprecados formalmente por la IETF (**RFC 8996**), incumplen estándares financieros como **PCI-DSS** y carecen de soporte para cifrados AEAD modernos, quedando expuestos a ataques históricos sobre modo CBC y hashes débiles (BEAST, POODLE).

---

## 4. Cómo Leer una Cipher Suite

En **TLS 1.2**, una cipher suite tiene 4 componentes principales:

```text
TLS _ ECDHE _ RSA _ WITH _ AES_256_GCM _ SHA384
       │       │              │             │
       │       │              │             └─ PRF / Hash (SHA-384)
       │       │              └─ Cifrado simétrico AEAD (AES 256 bits en modo GCM)
       │       └─ Autenticación del certificado (firma RSA)
       └─ Intercambio de llaves efímeras (ECDHE -> garantiza Forward Secrecy)
```

En **TLS 1.3**, el intercambio de llaves y la autenticación se negocian por separado, así que el nombre es más corto y limpio: `TLS_AES_256_GCM_SHA384` o `TLS_CHACHA20_POLY1305_SHA256`.

### Cifrados que el auditor marca como inseguros (`src/tls_auditor.py`)
- **`NULL` / `ANON` / `EXPORT`:** sin cifrado, sin autenticación del servidor o con llaves debilitadas deliberadamente (vulnerables a FREAK/Logjam).
- **`RC4`:** cifrado de flujo con sesgos estadísticos demostrados; prohibido por RFC 7465.
- **`3DES`:** tamaño de bloque de 64 bits vulnerable al ataque **Sweet32** (colisiones tras ~32 GB de tráfico).
- **`CBC-SHA1` (`CBC_SHA`):** modo CBC no-AEAD vulnerable a oráculos de padding (Lucky13) combinado con MAC SHA-1 obsoleto.

---

## 5. Certificados X.509, PKI y Gestión del Ciclo de Vida

Un certificado **X.509** vincula criptográficamente una identidad (uno o más dominios) con una llave pública, respaldado por la firma digital de una **Autoridad Certificadora (CA)**.

Campos críticos que audita `src/tls_auditor.py`:
1. **Tamaño de llave pública:**
   - **RSA < 2048 bits** (ej. `RSA-1024`): considerado rompible con recursos computacionales modernos; incumple NIST SP 800-57.
   - **ECDSA P-256 / P-384:** ofrece seguridad equivalente a RSA 3072/7680 con llaves mucho más pequeñas y handshakes más rápidos.
2. **Algoritmo de firma:** `SHA-1` y `MD5` sufren ataques prácticos de colisión (como *SHAttered* para SHA-1); hoy solo se aceptan `SHA-256`, `SHA-384` o `SHA-512`.
3. **Ventana de expiración (`not_after`):** un certificado vencido provoca caídas inmediatas de servicios bancarios o empuja a clientes a desactivar la verificación TLS (`verify=False`), abriendo la puerta a ataques MitM. Monitorear umbrales de **60 días (preventivo)** y **30 días (urgente)** y automatizar con **ACME / cert-manager** evita incidentes operativos.
4. **Cadena de confianza (`self_signed`):** los certificados autofirmados no tienen validación de una CA confiable; si un servicio interno usa autofirmados, los clientes suelen deshabilitar la validación de certificados.
5. **Coincidencia SAN (*Subject Alternative Name*):** los clientes modernos validan el hostname exclusivamente contra la extensión **SAN** (no el campo legado `CN`). Un wildcard como `*.caribedigital.local` cubre exactamente un subnivel (`gateway.caribedigital.local`), pero **no** `a.b.caribedigital.local` ni el dominio raíz `caribedigital.local`.

---

## 6. ¿Por Qué Importan los Guardrails de Loopback?

En ciberseguridad profesional, una herramienta mal acotada puede convertirse en un incidente de seguridad o en un problema legal:

- **Marco ético y legal:** escanear redes o servidores de terceros sin autorización explícita y documentada viola políticas corporativas y leyes de delitos informáticos (en Colombia, la **Ley 1273 de 2009**).
- **Diseño *Secure by Default* (`src/guardrails.py`):**
  - Toda función de sondeo activo exige pasar por `validate_loopback_target()`, que usa `ipaddress.ip_address(ip).is_loopback` para permitir únicamente `127.0.0.0/8`, `::1` y `localhost`.
  - **Sin resolución DNS externa:** si un usuario pasa un dominio como `example.com`, se rechaza *antes* de consultar DNS. Esto también previene vulnerabilidades tipo **DNS Rebinding** y **SSRF**.
- **Auditoría reproducible sin ruido de red:** separar el motor de clasificación (`audit_service_inventory`, `audit_tls_fleet`) del transporte de red permite ejecutar auditorías deterministas en pipelines CI/CD y demostrar hallazgos sin tocar infraestructura de producción.

---

## 7. Nueve Preguntas y Respuestas de Entrevista (Q&A)

### 1. ¿Cuál es la diferencia entre un puerto `closed` y un puerto `filtered` durante una auditoría de red?
**Respuesta:** Un puerto `closed` responde activamente con un paquete TCP `RST` (*Reset*), lo que confirma que el host está vivo y accesible pero sin un demonio escuchando en ese puerto. Un puerto `filtered` no responde antes del timeout (o devuelve un error ICMP administrativo), lo que indica que un firewall o grupo de seguridad está descartando (`DROP`) los paquetes en el camino.

### 2. ¿Por qué tu proyecto bloquea IPs externas en `src/guardrails.py`? ¿Cómo funciona técnicamente ese bloqueo?
**Respuesta:** Es un control *secure by default* para garantizar uso 100% ético y defensivo en pruebas locales. Técnicamente, `validate_loopback_target()` solo acepta el literal `localhost` (mapeado directo a `127.0.0.1`) o direcciones cuya validación en `ipaddress.ip_address(...).is_loopback` sea `True`. Al no resolver dominios externos por DNS, además evita fugas de consultas DNS y ataques de DNS rebinding.

### 3. ¿Por qué elegiste `ThreadPoolExecutor` en lugar de `ProcessPoolExecutor` para escanear puertos?
**Respuesta:** Porque el sondeo TCP es una tarea **I/O-bound**: el cuello de botella es el tiempo de espera de red y timeouts, no el cálculo en CPU. En Python, las operaciones de socket liberan el GIL, así que múltiples hilos en `ThreadPoolExecutor` ejecutan conexiones concurrentes con mucho menor sobrecarga de memoria y arranque que levantar múltiples procesos.

### 4. ¿Qué significa *Perfect Forward Secrecy (PFS)* y por qué TLS 1.3 lo hace obligatorio?
**Respuesta:** PFS garantiza que, aunque un atacante robe hoy la llave privada del certificado del servidor, **no podrá descifrar tráfico capturado en el pasado**. Esto se logra negociando llaves de sesión temporales con intercambio efímero (`ECDHE`) que se descartan al terminar la conexión. En TLS 1.2 aún era posible configurar intercambio RSA estático sin PFS; TLS 1.3 eliminó esa opción por completo.

### 5. ¿Por qué `TLSv1.0`, `RC4` y `3DES` son inaceptables en entornos bancarios?
**Respuesta:** `TLSv1.0` y `TLSv1.1` están deprecados por RFC 8996 e incumplen PCI-DSS. `RC4` tiene sesgos criptográficos explotables que permiten recuperar bytes del texto plano, y `3DES` usa bloques de 64 bits vulnerables al ataque **Sweet32**. En entornos financieros se exige mínimo TLS 1.2 con suites AEAD (`AES-GCM` o `ChaCha20-Poly1305`), y preferiblemente TLS 1.3.

### 6. ¿Por qué un certificado con clave `RSA-1024` o firma `SHA-1` se marca como `CRÍTICA`?
**Respuesta:** Una clave RSA de 1024 bits no ofrece margen de seguridad frente a la capacidad de factorización moderna (NIST recomienda mínimo 2048 bits o ECDSA P-256). Por su parte, `SHA-1` ya tiene colisiones prácticas demostradas, lo que en teoría permitiría falsificar certificados si una CA aún firmara con SHA-1.

### 7. ¿Qué pasa si un certificado es válido en fecha, pero el hostname no está en el campo SAN?
**Respuesta:** Los navegadores y clientes TLS modernos rechazan la conexión por *hostname mismatch*, porque un certificado válido para `portal-old.caribedigital.local` no prueba identidad para `admin.caribedigital.local`. Si los desarrolladores "resuelven" el error desactivando verificación (`verify=False`), dejan el servicio completamente vulnerable a ataques Man-in-the-Middle.

### 8. En la flota sintética, ¿por qué exponer PostgreSQL (`5432`), Redis (`6379`) o MongoDB (`27017`) es severidad `ALTA` aunque el servidor tenga HTTPS?
**Respuesta:** Porque HTTPS en el puerto `443` solo protege el tráfico HTTP/API hacia ese puerto; no protege puertos de bases de datos abiertos en paralelo. Exponer bases de datos o cachés en memoria (especialmente Redis sin autenticación `NOAUTH`) amplía la superficie de ataque, facilita movimiento lateral y permite exfiltración directa de datos sin pasar por el API Gateway ni sus controles de autenticación.

### 9. ¿Cómo llevarías un auditor como este a producción dentro de un pipeline DevSecOps?
**Respuesta:** Lo integraría como un paso automatizado en CI/CD y en tareas programadas internas contra entornos autorizados (staging/producción): primero verificando manifiestos/infraestructura como código (IaC) para evitar puertos prohibidos (`21`, `23`, DBs públicas), luego monitoreando fechas de expiración de certificados con alertas a 60 y 30 días hacia Slack/PagerDuty o un SIEM, y finalmente usando el **Risk Score (0–100)** como *quality gate* para bloquear despliegues que introduzcan hallazgos críticos.
