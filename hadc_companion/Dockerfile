FROM ghcr.io/home-assistant/base-python:3.14-alpine3.24-2026.08.0

ARG BUILD_VERSION=0.5.7
ARG BUILD_ARCH=amd64

COPY requirements.txt /tmp/hadc-requirements.txt
RUN python3 -m pip install --no-cache-dir --only-binary=:all: --target /opt/hadc-companion/vendor -r /tmp/hadc-requirements.txt

# Make the pinned dependencies available even when the base image's init
# sanitizes PYTHONPATH, and to the exec-restarted reader process.
RUN python3 -I -c "import site; from pathlib import Path; Path(site.getsitepackages()[0], 'hadc-companion-vendor.pth').write_text('/opt/hadc-companion/vendor\n', encoding='utf-8')" \
    && python3 -I -c "import cryptography, yaml, securetar, nacl"

WORKDIR /opt/hadc-companion
COPY hadc_companion/ ./hadc_companion/

ENV PYTHONPATH=/opt/hadc-companion/vendor \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HADC_CONFIG_ROOT=/homeassistant \
    HADC_DATA_ROOT=/data \
    HADC_LISTEN_HOST=0.0.0.0 \
    HADC_LISTEN_PORT=18091 \
    HADC_COMPANION_VERSION=${BUILD_VERSION}

LABEL \
    io.hass.version="${BUILD_VERSION}" \
    io.hass.type="app" \
    io.hass.arch="${BUILD_ARCH}" \
    io.hass.name="HADC Companion" \
    io.hass.description="Paired companion for Home Assistant Deployment Center" \
    io.hass.url="https://github.com/obiit/home-assistant-deployment-center-apps" \
    org.opencontainers.image.title="HADC Companion" \
    org.opencontainers.image.description="Home Assistant configuration inventory, source review and verified backup" \
    org.opencontainers.image.source="https://github.com/obiit/home-assistant-deployment-center-apps"

EXPOSE 18091
CMD ["python3", "-m", "hadc_companion"]
