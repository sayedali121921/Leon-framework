FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY framework ./framework
RUN pip install --no-cache-dir .
COPY ui ./ui
COPY docs ./docs
RUN mkdir -p /app/data/rag_snapshots

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["cyber-agent", "api", "--profile", "local", "--port", "8000"]

