# Minimal non-root HTTP sidecar for non-Python runtimes.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --create-home --uid 10001 aegis

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY policies ./policies

RUN pip install --upgrade pip \
    && pip install ".[server]" \
    && chown -R aegis:aegis /app

USER aegis

EXPOSE 8787

# Bind all interfaces inside the container; HMAC still required unless env/flags say otherwise.
CMD ["aegis", "serve", "--host", "0.0.0.0", "--port", "8787", "--policy", "policies/demo.yaml"]
