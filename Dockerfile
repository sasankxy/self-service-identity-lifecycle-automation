# IdentityOS: FastAPI backend + static frontend in one image (used by Render, see render.yaml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# OpenCV (pulled in by rapidocr) needs libGL and glib at runtime.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

COPY backend backend
COPY frontend frontend
COPY deploy/start.sh deploy/start.sh
RUN chmod +x deploy/start.sh && useradd --create-home --uid 10001 app && chown -R app /srv
USER app

WORKDIR /srv/backend
ENV FRONTEND_DIR=/srv/frontend
EXPOSE 10000
CMD ["/srv/deploy/start.sh"]
