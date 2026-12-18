# Secure Course Registration System - production image
# - slim base, non-root user, hash-verified dependencies, no build tools at runtime
FROM python:3.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production \
    DATABASE_PATH=/data/crs.sqlite3

WORKDIR /srv/crs
COPY requirements.txt .
RUN pip install --require-hashes -r requirements.txt \
 && groupadd --system crs && useradd --system --gid crs --no-create-home --shell /usr/sbin/nologin crs \
 && mkdir -p /data && chown crs:crs /data

COPY --chown=root:root app ./app
COPY --chown=root:root scripts/entrypoint.sh ./entrypoint.sh
COPY --chown=root:root gunicorn.conf.py ./gunicorn.conf.py
RUN chmod 0755 ./entrypoint.sh

USER crs
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1
ENTRYPOINT ["./entrypoint.sh"]
