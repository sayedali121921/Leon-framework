FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY framework ./framework
COPY ui ./ui
RUN pip install --no-cache-dir .
COPY docs ./docs
RUN mkdir -p /app/data/rag_snapshots
RUN groupadd --gid 1000 leon \
    && useradd --uid 1000 --gid leon --create-home leon \
    && chown -R leon:leon /app

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
USER leon
CMD ["cyber-agent", "api", "--profile", "local", "--port", "8000"]
