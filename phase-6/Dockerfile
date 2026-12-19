FROM python:3.9.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

COPY requirements-docker.txt .
RUN pip install --no-cache-dir -r requirements-docker.txt
COPY requirements-report.txt .
RUN pip install --no-cache-dir --default-timeout=120 --retries 8 -r requirements-report.txt
COPY requirements-ai.txt .
RUN pip install --no-cache-dir --default-timeout=120 --retries 8 -r requirements-ai.txt

COPY src/ ./src/
RUN mkdir -p /app/reports

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=8)" || exit 1

CMD ["python", "src/app.py"]
