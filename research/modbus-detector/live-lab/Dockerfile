# Build context: research/modbus-detector
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev iproute2 tcpdump python3-venv && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir numpy==2.3.5 pandas==2.3.3 scikit-learn==1.7.2
WORKDIR /app
COPY v3/site_monitor.py v3/pk3io.py v3_2/site_monitor32.py v3_4/site_monitor33.py v3_4/site_monitor34.py detector/
COPY v3_4/pk3s7.c v3_4/
COPY live-lab/lab/ live-lab/lab/
RUN gcc -O2 -pthread -o live-lab/lab/pk3live live-lab/lab/pk3live.c -lm
ENV PATH=/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV PYTHONPATH=/app/detector:/app/live-lab/lab PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "live-lab/lab/lab.py"]
