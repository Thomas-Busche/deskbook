FROM python:3.13-slim

LABEL org.opencontainers.image.title="Deskbook" \
      org.opencontainers.image.description="Selbst gehostetes Mehrbenutzer-Adressbuch für RustDesk" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DESKBOOK_DATA_DIR=/data \
    TZ=Europe/Berlin

RUN groupadd --system --gid 10001 deskbook \
 && useradd --system --uid 10001 --gid deskbook --home-dir /app --shell /usr/sbin/nologin deskbook \
 && mkdir -p /data \
 && chown deskbook:deskbook /data

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY wsgi.py gunicorn.conf.py ./

USER deskbook
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]

CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"]
