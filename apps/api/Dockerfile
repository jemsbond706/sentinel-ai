# Build context is the repository root (see infra/docker/compose.yaml) so the API image can
# include the AI Gateway package. Dockerfile.dockerignore limits what the context sends.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY apps/api/requirements.txt .
RUN python -m pip install --no-cache-dir pip==26.3 \
    && python -m pip install --no-cache-dir -r requirements.txt
COPY --chown=10001:10001 services/ai-gateway/sentinel_ai_gateway ./sentinel_ai_gateway
COPY --chown=10001:10001 apps/api/sentinel_api ./sentinel_api
# Activity log directory; Compose mounts a named volume here, which inherits this ownership.
RUN mkdir -p /var/log/sentinel && chown 10001:10001 /var/log/sentinel && chmod 750 /var/log/sentinel
USER 10001:10001
EXPOSE 8000
# The tables are made by the `migrate` service with the account of the owner; the API has no right to.
CMD ["uvicorn", "sentinel_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
