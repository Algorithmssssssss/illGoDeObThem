FROM python:3.12-slim

ENV HOME=/tmp
WORKDIR /app

# reFlutter shells out to Java tooling when it repackages an APK (zip/align),
# so a headless JRE needs to be on PATH. ca-certificates lets it fetch the
# matching pre-patched Flutter engine over HTTPS from GitHub at patch time.
# uber-apk-signer (a single JAR, same "pin a GitHub release" pattern as
# worker-android's JADX/apktool) optionally debug-signs the patched APK so it's
# installable without a manual signing step. curl is only needed to fetch it,
# so it's purged afterwards to keep the image lean.
ARG UBER_APK_SIGNER_VERSION=1.3.0
RUN apt-get update && apt-get install -y --no-install-recommends \
        default-jre-headless ca-certificates curl && \
    curl -fsSL -o /opt/uber-apk-signer.jar \
        "https://github.com/patrickfav/uber-apk-signer/releases/download/v${UBER_APK_SIGNER_VERSION}/uber-apk-signer-${UBER_APK_SIGNER_VERSION}.jar" && \
    apt-get purge -y curl && apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

ENV UBER_APK_SIGNER_JAR=/opt/uber-apk-signer.jar

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY reflutter_svc ./reflutter_svc

CMD ["celery", "-A", "reflutter_svc.celery_app", "worker", "-Q", "reflutter", "--loglevel=INFO", "--concurrency=1"]
