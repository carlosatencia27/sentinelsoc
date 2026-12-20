#!/usr/bin/env bash
# Escaneo de seguridad del repositorio con las mismas imágenes fijadas que usa SecureFlow.
# Falla (código distinto de 0) si hay secretos, hallazgos de código de severidad alta o
# vulnerabilidades/configuraciones HIGH o CRITICAL con arreglo disponible.
set -euo pipefail
SRC="$(cd "${1:-.}" && pwd)"
echo "== Gitleaks (secretos) =="
docker run --rm --network none -v "$SRC:/src:ro" ghcr.io/gitleaks/gitleaks:v8.21.2 \
  dir /src --redact --no-banner --exit-code 1
echo "== Semgrep (código) =="
docker run --rm -v "$SRC:/src:ro" semgrep/semgrep:1.189.0 \
  semgrep scan --metrics=off --config p/default --severity ERROR --error --quiet \
  --exclude node_modules --exclude dist /src
echo "== Trivy (dependencias y configuración) =="
docker run --rm -v "$SRC:/src:ro" aquasec/trivy:0.77.0 \
  fs --scanners vuln,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --quiet \
  --skip-dirs /src/frontend/node_modules /src
echo "Escaneo de seguridad: sin hallazgos que bloqueen."
