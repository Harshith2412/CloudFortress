# CloudFortress control plane image. Build: docker build -f infrastructure/Dockerfile -t cloudfortress:0.1.0 .
# NOT BUILT in the recorded environment (no container runtime). Pin the base image by digest before release.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN useradd --system --uid 10001 --home /app cf
WORKDIR /app
COPY requirements.lock ./
RUN grep -vE '^(pytest|pytest-cov|ruff)==' requirements.lock > req.txt && pip install -r req.txt "psycopg[binary]==3.2.3" && rm req.txt
COPY backend ./backend
COPY security ./security
COPY integrations ./integrations
COPY frontend/dist ./frontend/dist
USER 10001
ENV PYTHONPATH=/app/backend CF_LAB_RUNTIME_DIR=/data/lab CF_EVIDENCE_DIR=/data/evidence
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')"
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
