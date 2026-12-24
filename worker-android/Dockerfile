FROM python:3.12-slim

ENV HOME=/tmp
WORKDIR /app

# Pinned JADX (dex→Java decompiler) and apktool (smali disassembler) releases.
# Both are plain Java tools (no native arch-specific builds), so unlike
# worker/Dockerfile's radare2 install this doesn't need a per-arch download.
ARG JADX_VERSION=1.5.6
ARG BUNDLETOOL_VERSION=1.18.3
ARG APKTOOL_VERSION=3.0.3

RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-21-jre-headless curl unzip ca-certificates && \
    curl -sL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" && \
    unzip -q /tmp/jadx.zip -d /opt/jadx && \
    chmod +x /opt/jadx/bin/jadx && \
    rm /tmp/jadx.zip && \
    curl -sL -o /opt/apktool.jar "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" && \
    curl -fsSL -o /opt/bundletool.jar "https://github.com/google/bundletool/releases/download/${BUNDLETOOL_VERSION}/bundletool-all-${BUNDLETOOL_VERSION}.jar" && \
    echo "a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29  /opt/bundletool.jar" | sha256sum -c - && \
    apt-get purge -y curl unzip && apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

ENV JADX_BIN=/opt/jadx/bin/jadx
ENV APKTOOL_JAR=/opt/apktool.jar

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Use the already-installed headless JRE. Extract the pinned verifier jars
# from Debian's signed packages without pulling in the desktop JRE/GTK stack.
ARG APKSIGNER_VERSION=35.0.2-1
RUN apt-get update && \
    mkdir -p /tmp/apksigner-package && cd /tmp/apksigner-package && \
    apt-get download apksigner=${APKSIGNER_VERSION} libapksig-java=${APKSIGNER_VERSION} && \
    dpkg-deb -x apksigner_*.deb extracted && dpkg-deb -x libapksig-java_*.deb extracted && \
    mkdir -p /usr/share/java /usr/share/doc/apksigner /usr/share/doc/libapksig-java && \
    cp -L extracted/usr/share/java/apksigner.jar /usr/share/java/apksigner.jar && \
    cp -L extracted/usr/share/java/apksig.jar /usr/share/java/apksig.jar && \
    cp extracted/usr/share/doc/apksigner/copyright /usr/share/doc/apksigner/copyright && \
    cp extracted/usr/share/doc/libapksig-java/copyright /usr/share/doc/libapksig-java/copyright && \
    printf '#!/bin/sh\nexec java -Xmx1024M -jar /usr/share/java/apksigner.jar "$@"\n' > /usr/local/bin/apksigner && \
    chmod +x /usr/local/bin/apksigner && \
    cd / && rm -rf /tmp/apksigner-package /var/lib/apt/lists/*

COPY worker_android ./worker_android

CMD ["celery", "-A", "worker_android.celery_app", "worker", "--loglevel=INFO", "--concurrency=1"]
