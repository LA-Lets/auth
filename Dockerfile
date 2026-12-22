FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN pip install --no-cache-dir .

EXPOSE 8000

# FORWARDED_ALLOW_IPS lists the proxies whose X-Forwarded-For header is believed. The default
# covers Docker's own networks; set it to the gateway's address to narrow it further.
CMD ["python", "docker_entrypoint.py", "sh", "-c", "kathayati init-db && (auth-kathayati-worker &) && exec uvicorn os_auth.main:app --host 0.0.0.0 --port ${PORT:-8000} --root-path /backend/lets/auth --proxy-headers --forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-127.0.0.1,172.16.0.0/12,192.168.0.0/16}"]
