FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
RUN pip install --upgrade pip \
 && pip install --no-cache-dir .

COPY src/ ./src/
COPY static/ ./static/

EXPOSE 8080

ENTRYPOINT ["python", "-m", "src.main"]
