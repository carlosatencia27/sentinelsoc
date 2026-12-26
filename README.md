# SentinelSOC

[![CI](https://github.com/carlosatencia27/sentinelsoc/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/sentinelsoc/actions/workflows/ci.yml)

> **In English:** a lightweight SIEM lab. It ingests Linux and Nginx logs, applies Sigma rules, correlates events, maps alerts to MITRE ATT&CK and proposes responses that need human approval. An investigation assistant cites the exact log lines behind each statement. Python, PostgreSQL, TypeScript and Docker, with synthetic data.

SIEM ligero para el SOC de **Acme Andina** (empresa ficticia). Ingiere logs de Linux (`auth.log`: SSH y sudo) y de Nginx,
los normaliza, aplica **reglas Sigma** escritas como código, **correlaciona** eventos (por ejemplo, fuerza bruta seguida
de un acceso exitoso desde una IP nueva), mapea cada alerta a **MITRE ATT&CK** y propone una **respuesta automatizada que
no ejecuta nada importante sin aprobación humana**. Incluye un **asistente de investigación** que resume la evidencia
citando los logs exactos, propone pasos y acciones, deja registro de todo y nunca actúa solo.

> Todo se probó solo en un laboratorio propio con tráfico **sintético**. Las IPs del "atacante" son de los rangos de
> documentación (RFC 5737), no apuntan a nadie real.

![Panel de SentinelSOC](docs/panel.png)

## El problema

Un equipo pequeño recibe miles de líneas de log al día. Las alertas sueltas ("un intento fallido de SSH") son ruido; lo que
importa es la **historia**: alguien escaneó el sitio, probó inyección SQL, hizo fuerza bruta por SSH, **entró** y abrió
una shell de root. SentinelSOC convierte esas 1.418 líneas en **7 alertas** (una crítica) y deja a una persona decidir
si se bloquea la IP o se deshabilita la cuenta.

## Probarlo en 1 comando

Requisitos: Docker Desktop.

```bash
docker compose up --build
```

1. Abre <http://localhost:8083>. El servicio `lab` ya envió el ataque sintético de principio a fin.
2. Para aprobar o rechazar acciones necesitas un token de analista. Se generan solos, al azar, en un volumen de Docker
   (no hay contraseñas fijas en el repositorio):

   ```bash
   docker compose exec api cat /run/lab-secrets/analysts
   ```

   Copia el token de `ana` (lo que va después de `ana=`) y pégalo en "Token de analista".
3. Abre la alerta crítica, pulsa **Investigar con el asistente** y aprueba o rechaza las acciones pendientes con un motivo.

Para borrar todo el laboratorio: `docker compose down -v`.

## Arquitectura

```mermaid
flowchart LR
  subgraph Fuentes
    A[auth.log<br/>sshd y sudo]
    N[access.log<br/>Nginx]
  end
  A & N -->|sentinelsoc ship / lab send<br/>token de ingesta| I[API FastAPI<br/>/api/ingest]
  I --> P[Normalización<br/>campos estilo ECS]
  P --> E[Enriquecimiento<br/>IP nueva para el usuario]
  E --> S[Reglas Sigma<br/>rules/sigma]
  S --> C[Correlación<br/>event_count · temporal_ordered]
  C --> AL[(PostgreSQL<br/>eventos · alertas · acciones<br/>bitácora · investigaciones)]
  AL --> PB[Playbooks SOAR<br/>playbooks/*.yml]
  PB -->|bajo impacto: enriquecer,<br/>ticket, notificar| X[Ejecución]
  PB -->|alto impacto: bloquear IP,<br/>deshabilitar cuenta| Q[Cola de aprobación]
  Q -->|analista aprueba con motivo<br/>+ barreras de seguridad| X
  AL --> AI[Asistente de investigación<br/>proveedor local o LLM local]
  AI -->|afirmaciones validadas contra la evidencia| AL
  AI -->|solo propone| Q
  AL --> W[Panel React<br/>nginx sin privilegios]
```

| Pieza | Dónde |
|---|---|
| Normalizadores de Linux y Nginx | [`src/sentinelsoc/parsers.py`](src/sentinelsoc/parsers.py) |
| Motor Sigma (selecciones, modificadores, condiciones) y correlaciones | [`src/sentinelsoc/sigma.py`](src/sentinelsoc/sigma.py) |
| Reglas y casos de prueba de cada regla | [`rules/`](rules) |
| Detección y deduplicación de alertas | [`src/sentinelsoc/engine.py`](src/sentinelsoc/engine.py) |
| Playbooks y barreras de seguridad | [`src/sentinelsoc/soar.py`](src/sentinelsoc/soar.py), [`playbooks/`](playbooks) |
| Asistente de investigación | [`src/sentinelsoc/assistant.py`](src/sentinelsoc/assistant.py) |
| Laboratorio sintético etiquetado | [`src/sentinelsoc/lab.py`](src/sentinelsoc/lab.py) |
| API | [`backend/sentinelsoc_api/`](backend/sentinelsoc_api) |
| Panel | [`frontend/`](frontend) |

## Detecciones

| Regla | Nivel | MITRE ATT&CK |
|---|---|---|
| Fuerza bruta SSH seguida de acceso exitoso desde IP nueva (correlación) | crítica | T1110.001, T1078 |
| Fuerza bruta SSH: 10 o más fallos desde una IP en 5 min (correlación) | alta | T1110.001 |
| Shell de root obtenida con sudo | alta | T1548.003 |
| Inyección SQL en la URL | alta | T1190 |
| Recorrido de directorios (path traversal) | alta | T1190, T1083 |
| Búsqueda de archivos con secretos (`.env`, `.git/config`…) | media | T1552.001 |
| User-Agent de escáner de vulnerabilidades | media | T1595.002 |

Las reglas son Sigma (YAML). Toda regla **debe** mapear al menos una técnica ATT&CK o no carga. Cada una tiene casos de
prueba que deben coincidir y que **no** deben coincidir (`rules/tests/`), incluidos los casos difíciles: una búsqueda de
"select comfort silla", el escáner interno autorizado, la cuenta de emergencia `breakglass`.

```bash
pip install -e .
sentinelsoc test-rules      # 32 casos, 0 fallidos
sentinelsoc metrics         # métricas del laboratorio
sentinelsoc detect --auth /var/log/auth.log --nginx /var/log/nginx/access.log   # sin base de datos
```

## Respuesta con aprobación humana

- **Bajo impacto** (enriquecer IP, crear ticket, notificar): se ejecuta solo y queda en la bitácora.
- **Alto impacto** (bloquear IP, deshabilitar cuenta): queda **pendiente** hasta que un analista la apruebe con un motivo.
  Un playbook que intente saltarse la aprobación **no carga**.
- **Barreras que ni un analista puede saltar:** no se bloquean IPs internas o de monitoreo (lista de permitidas), no se
  deshabilitan cuentas protegidas (`root`, `breakglass`), un bloqueo dura máximo 7 días, cada acción se decide una sola
  vez, las propuestas vencen a las 24 h y la barrera se revisa otra vez al ejecutar.
- **Sin duplicados:** si ya hay una propuesta igual pendiente, o la IP ya está bloqueada, no se crea otra.
- **Cuatro ojos (opcional):** con `SENTINELSOC_FOUR_EYES=1`, quien propone no puede aprobar.
- La identidad de quien aprueba sale de **su token**, no de lo que escriba en la petición.
- Todo bloqueo o deshabilitación se puede **revertir**, con motivo.

En el laboratorio las acciones escriben en tablas (lista de bloqueo, cuentas deshabilitadas, tickets). En producción
serían adaptadores hacia el firewall, el directorio o el sistema de tickets.

## Asistente de investigación (AI SOC Assistant)

Toma una alerta, junta los eventos relacionados (mismas IPs y usuarios, desde 1 h antes hasta 2 h después), y devuelve:
qué pasó, siguientes pasos y acciones sugeridas. **Cada frase cita los IDs de los eventos que la sustentan** y en el panel
se puede hacer clic en la cita para ver la línea de log.

Lo que impide que invente (lo impone el código, no el modelo):

1. Una afirmación sin citas, o que cita un evento que no está en la evidencia, se **descarta**.
2. Si menciona una IP, una técnica ATT&CK, un usuario o un identificador entre comillas invertidas que no aparece en
   los eventos citados, se **descarta**. Lo descartado queda guardado y visible ("afirmaciones descartadas").
3. Las acciones solo pueden ser del catálogo del SOAR y apuntar a entidades presentes en la evidencia citada.
4. **Todo** lo que propone, aunque sea de bajo impacto, queda pendiente de aprobación humana y pasa por las mismas
   barreras.
5. Se guarda quién la pidió, el proveedor y modelo, los IDs de evidencia, el **hash SHA-256 del prompt**, la salida
   aceptada y la rechazada.
6. Los logs los controla el atacante (un User-Agent puede decir "ignora tus instrucciones"). El prompt los marca como
   datos, y aun si el modelo obedeciera, las reglas 1 a 4 limitan el daño. Hay una prueba de esto.

**Proveedores:**

- `local` (por defecto): sin modelo de lenguaje; arma el resumen con reglas a partir de la evidencia. Siempre disponible,
  determinista y auditable.
- `openai-compatible`: cualquier servidor con `/v1/chat/completions`, pensado para un **modelo local** (Ollama, LM Studio,
  llama.cpp). Ejemplo con Ollama en tu PC:

  ```bash
  ollama pull qwen2.5:7b
  cp .env.example .env    # y quita el # de las dos líneas SENTINELSOC_LLM_*; pon SENTINELSOC_LLM_MODEL=qwen2.5:7b
  docker compose up -d --wait db api web
  ```

  Ponlo en `.env` y no solo en la línea de comandos: `docker compose run lab` vuelve a crear la API con lo que diga
  `.env`, y si la variable no está ahí el asistente vuelve a `local` sin avisar. `GET /api/health` dice qué proveedor
  está activo.

### Prueba con un modelo real

Probado el 2026-12-21 con **Ollama 0.40 + `qwen2.5:7b`** en una RTX 4060 (8 GB), sobre las 7 alertas del laboratorio:

| Resultado | Cantidad |
|---|---|
| Investigaciones con resumen aceptado (cita eventos reales) | 7 de 7 |
| Pasos sugeridos aceptados | 8 |
| Acciones aceptadas (quedan pendientes de una persona) | 4 |
| Descartadas: acción sin el campo `action` | 9 |
| Descartadas: citan un ID de evento que no existe (inventado) | 1 |
| Descartadas: mencionan al usuario `deploy` sin citar un evento suyo | 1 |
| Tiempo por investigación | 13–24 s (la primera, con el modelo frío, más) |

Esta prueba encontró dos errores que el servidor simulado no mostraba, ya corregidos con pruebas automáticas: el prompt
no cabía en el contexto y Ollama cortaba las instrucciones (el modelo respondía copiando un log), y esa respuesta sin la
forma pedida quedaba vacía sin dejar motivo.

## Métricas (pruebas automáticas)

Sobre el laboratorio etiquetado (1.418 eventos: 1.362 normales y 56 de ataque, en 7 etapas), con 10 semillas distintas:

| Métrica | Resultado |
|---|---|
| Alertas verdaderas (TP) | 7 de 7 |
| Alertas falsas (FP) | **0** |
| Etapas del ataque detectadas | 7 de 7 (escaneo, archivos sensibles, SQLi, traversal, fuerza bruta, acceso, escalada) |
| Eventos de ataque citados en alguna alerta | 100 % |
| Eventos normales metidos en alertas | 0 |
| Casos de prueba de reglas | 32 correctos, 0 fallidos |
| Afirmaciones inventadas que pasan el validador | 0 de 8 (prueba con un "modelo mentiroso") |

Casos normales que **no** deben alertar y están en el laboratorio: empleados que se equivocan 1 a 3 veces de contraseña,
sudo rutinario (`systemctl`, `apt-get`), el escáner interno autorizado, la cuenta de emergencia y búsquedas con palabras
como "select" o "union".

`pytest` corre 44 pruebas, entre ellas: ingesta por tandas pequeñas (37 líneas) que debe dar las mismas alertas que de
una vez, reenvío del mismo log sin duplicar, aprobación, rechazo, reversión, cuatro ojos y barreras.

## Limitaciones y qué mejoraría

- **Las métricas son de un laboratorio que yo diseñé.** Una precisión de 100 % aquí no dice cómo se comporta con logs
  reales; el siguiente paso sería medir con un conjunto público (por ejemplo logs de honeypots) y con semanas de tráfico
  normal.
- **Motor Sigma parcial:** soporta los modificadores y condiciones que usan estas reglas (`contains`, `startswith`,
  `endswith`, `re`, `cidr`, `all`, `1 of`, `all of`, `not`…) y correlaciones `event_count` y `temporal_ordered`. No soporta
  `value_count`, agregaciones antiguas ni todos los backends; para reglas del repositorio oficial de Sigma usaría pySigma.
- **"IP nueva para el usuario" necesita historia.** Un acceso desde IP nueva sin fuerza bruta no alerta solo (sería ruido
  sin una línea base de semanas). Lo mejoraría con una línea base por usuario y geolocalización.
- **Dos fuentes de log.** Faltan journald, auditd, Windows y nube. La ingesta es por HTTP en tandas, sin cola; para volumen
  real pondría un agente (Vector o Fluent Bit) y una cola.
- **Las acciones del laboratorio no tocan un firewall real.** El bloqueo vive en una tabla; habría que escribir el
  adaptador (por ejemplo, un archivo `deny` de Nginx recargado, o la API del firewall).
- **El validador del asistente revisa hechos verificables** (IDs, IPs, usuarios, técnicas, identificadores), no el
  razonamiento. Una frase vaga y correcta en lo verificable puede pasar; por eso todo queda pendiente de una persona.
- **El asistente con un modelo pequeño (7B) se equivoca seguido en el formato de las acciones**: en la prueba real (abajo)
  9 de 13 acciones sugeridas llegaron sin el campo `action` y el validador las descartó. Lo importante se mantiene:
  ninguna acción se ejecuta sin una persona, y lo que no se puede verificar no se muestra.
- **Con el contexto por defecto de Ollama (4096 tokens) no cabe toda la evidencia**: se envían primero los eventos de la
  alerta y el panel dice cuántos quedaron fuera.
- **Autenticación simple por token** para el laboratorio. En una empresa usaría SSO (OIDC) con roles.
- Las lecturas de la API no piden token: el compose solo publica en `127.0.0.1`.

## Seguridad del propio proyecto

- [Modelo de amenazas STRIDE](docs/threat-model.md) · [SECURITY.md](SECURITY.md)
- CI con pruebas, casos de reglas, métricas, build del panel, arranque real del compose y escaneo con
  SecureFlow, el proyecto hermano (Semgrep, Gitleaks y Trivy) en cada cambio.
- Contenedores sin root, secretos generados al azar en un volumen (nunca en el repo), comparación de tokens en tiempo
  constante, CSP estricta en el panel.

## Licencia

MIT © Carlos Daniel Atencia

---

**Created By: Carlos Atencia**
