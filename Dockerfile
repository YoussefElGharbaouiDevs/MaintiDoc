FROM node:22-slim AS ui
WORKDIR /build/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN mkdir -p ../src/cybersecassist/api && npm run build

FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app && mkdir /data && chown app /data
WORKDIR /srv
COPY requirements.lock ./
# Version CPU de torch : les modèles de recherche tournent sur CPU, le modèle de réponse est distant.
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
    && grep -viE "^(torch|nvidia-|cuda-|triton)" requirements.lock > cpu.txt && pip install --no-cache-dir -r cpu.txt
COPY pyproject.toml README.md ./
COPY config ./config
COPY prompts ./prompts
COPY corpus/manifest.yaml ./corpus/manifest.yaml
COPY src ./src
COPY --from=ui /build/src/cybersecassist/api/static ./src/cybersecassist/api/static
RUN pip install --no-cache-dir --no-deps "." "mlflow-skinny>=3,<4"
ENV CYBERSEC_DATA_DIR=/data CYBERSEC_HOST=0.0.0.0 PYTHONUNBUFFERED=1
USER app
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --start-period=40s CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1
CMD ["python", "-m", "cybersecassist.api"]
