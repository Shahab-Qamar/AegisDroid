FROM python:3.13-slim-bookworm

ARG JADX_VERSION=1.5.0
ARG APKTOOL_VERSION=2.9.3

RUN apt-get clean && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get update --fix-missing && \
    apt-get install -y --no-install-recommends \
        libmagic1 \
        file \
        wget \
        unzip \
        default-jre-headless && \
    rm -rf /var/lib/apt/lists/*

# Install JADX
RUN wget -q https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip \
    -O /tmp/jadx.zip && \
    unzip -q /tmp/jadx.zip -d /opt/jadx && \
    rm /tmp/jadx.zip && \
    chmod +x /opt/jadx/bin/jadx

ENV PATH="/opt/jadx/bin:$PATH"

# Install Apktool
RUN wget -q https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool \
    -O /usr/local/bin/apktool && \
    wget -q https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar \
    -O /usr/local/bin/apktool.jar && \
    chmod +x /usr/local/bin/apktool

WORKDIR /app

COPY . .
RUN pip install --no-cache-dir uv==0.13.7 \
 && uv sync --locked --no-dev --no-editable --python /usr/local/bin/python
ENV PATH="/app/.venv/bin:$PATH"

# Create a dedicated non-root user and chown all writable paths. The container
# runs as this UID in production so a compromised analyzer can't write outside
# the scan/upload/report roots or the SQLite data dir.
RUN groupadd --system --gid 1001 aegis \
 && useradd --system --uid 1001 --gid aegis --create-home --shell /usr/sbin/nologin aegis \
 && mkdir -p /tmp/aegis/uploads /tmp/aegis/reports /tmp/aegis/scans /data \
 && chown -R aegis:aegis /app /tmp/aegis /data

ENV AEGIS_PROJECT_ROOT=/app
ENV AEGIS_HOME=/data
ENV AEGIS_DATA_DIR=/data/data
ENV JADX_PATH=/opt/jadx/bin/jadx
ENV APKTOOL_PATH=/usr/local/bin/apktool

USER aegis

EXPOSE 9005

# Container-level healthcheck so orchestrators (docker-compose, Kubernetes, etc.)
# can detect a wedged backend.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -qO- http://127.0.0.1:9005/api/health >/dev/null 2>&1 || exit 1

CMD ["uvicorn", "aegis.app:app", "--host", "0.0.0.0", "--port", "9005"]
