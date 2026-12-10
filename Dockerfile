FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN pip install --no-cache-dir .

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "eval \"$(python -c 'from dotenv import dotenv_values; import shlex; [print(f\"export {k}={shlex.quote(v or str())}\") for k, v in dotenv_values(\".env\").items()]')\" && kathayati init-db && (auth-kathayati-worker &) && exec uvicorn os_auth.main:app --host 0.0.0.0 --port ${PORT:-8000} --root-path /backend/lets/auth --proxy-headers --forwarded-allow-ips='*'"]
