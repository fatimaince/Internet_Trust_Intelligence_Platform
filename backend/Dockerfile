FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY backend/ /app/backend/
COPY backend/entrypoint.sh /usr/local/bin/iti-entrypoint
RUN chmod 0755 /usr/local/bin/iti-entrypoint \
    && addgroup --system app \
    && adduser --system --ingroup app --home /home/app app \
    && mkdir -p /app/backend/data \
    && chown -R app:app /app/backend

WORKDIR /app/backend
USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

ENTRYPOINT ["/usr/local/bin/iti-entrypoint"]
