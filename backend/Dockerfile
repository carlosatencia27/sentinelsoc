FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENTINELSOC_HOME=/srv
RUN useradd --create-home --uid 10001 app && mkdir -p /run/lab-secrets && chown app:app /run/lab-secrets
WORKDIR /srv
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY backend/sentinelsoc_api ./sentinelsoc_api
COPY rules ./rules
COPY playbooks ./playbooks
COPY lab ./lab
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["uvicorn", "sentinelsoc_api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
