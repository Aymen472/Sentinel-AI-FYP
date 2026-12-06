FROM python:3.9.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8002

COPY requirements-docker.txt .
RUN pip install --no-cache-dir -r requirements-docker.txt

COPY config/ ./config/
COPY data/ ./data/
COPY docs/ ./docs/
COPY src/ ./src/
RUN mkdir -p /app/reports

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=3)" || exit 1

CMD ["python", "src/app.py"]
