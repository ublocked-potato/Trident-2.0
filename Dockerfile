# ── Stage 1: builder ──────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
RUN pip install --upgrade pip \
 && pip install --no-cache-dir --prefix=/install .

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM python:3.12-slim

WORKDIR /app

RUN useradd --no-create-home --shell /bin/false --uid 1001 proxy

COPY --from=builder /install /usr/local
COPY src/ ./src/
COPY static/ ./static/

RUN chown -R proxy:proxy /app

USER proxy

# Render injects PORT at runtime — we read it in config.py
EXPOSE 8080

ENTRYPOINT ["python", "-m", "src.main"]
