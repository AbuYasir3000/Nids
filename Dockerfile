FROM node:22.23.5-trixie-slim@sha256:68c76cfad89921b927eae28ba21407475e29d0ce450afcdbe70c1532db042b64 AS frontend

WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
ENV VITE_API_URL=""
RUN npm run build

FROM python:3.13.18-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/var/lib/netra \
    NETRA_FRONTEND_DIR=/app/frontend/dist \
    NETRA_RESULTS_DIR=/var/lib/netra/results \
    NETRA_RESEARCH_CANDIDATES_DIR=/app/models/phase17-candidates \
    NETRA_MODEL_LIFECYCLE_STATE=/var/lib/netra/lifecycle-v1.json

WORKDIR /app
COPY requirements-runtime.txt requirements-benchmark.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements-runtime.txt \
    && python -m pip check
RUN groupadd --gid 10001 netra \
    && useradd --uid 10001 --gid netra --home-dir /var/lib/netra --no-create-home netra \
    && install -d -o netra -g netra /var/lib/netra /var/lib/netra/results \
    && mkdir /app/models

COPY api.py ./
COPY src/ ./src/
COPY benchmarks/capture-drift-v1.json ./benchmarks/
COPY benchmarks/shared-flow-contract-v1.json benchmarks/model-candidates-v1.reference.json benchmarks/evaluation-protocol-v1.json benchmarks/calibration-selection-v1.reference.json benchmarks/phase19-evaluation-v1.reference.json ./benchmarks/
COPY --from=frontend /build/dist/ ./frontend/dist/

USER netra
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=5s --start-period=20s --retries=5 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/readyz', timeout=3).close()"]
CMD ["python", "-m", "uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
