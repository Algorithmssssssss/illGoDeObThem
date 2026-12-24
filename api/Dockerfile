FROM python:3.12-slim

WORKDIR /app

# Provisioning profiles are signed CMS containers. The base image normally
# includes this CLI through ca-certificates; ensure it remains available.
RUN command -v openssl >/dev/null || \
    (apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*)

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
