#!/usr/bin/env bash
# Build iOSDeOb's service images for multiple CPU architectures and push them
# to Docker Hub, so anyone can run the prebuilt stack with:
#
#     docker compose -f docker-compose-pull.yml up -d
#
# Each service <name> is published as  $DOCKER_NS/iosdeob-<name>:$TAG
# Full-suite images match docker-compose-pull.yml. The webdeob and
# webdeob-mcp images match compose.pull.yaml in the standalone ZIP.
#
# Usage:
#   ./build-and-push.sh                 # build & push ALL services
#   ./build-and-push.sh reflutter       # just the reflutter image
#   ./build-and-push.sh api web         # a subset
#   ./build-and-push.sh webdeob webdeob-mcp  # standalone and its optional MCP
#
# Config (environment overrides):
#   DOCKER_NS   Docker Hub namespace (user/org)   [default: algorithmss]
#   TAG         image tag to publish              [default: latest]
#   PLATFORMS   target architectures              [default: linux/amd64,linux/arm64]
#   BUILDER     buildx builder name               [default: iosdeob-builder]
#
# Prerequisites:
#   - Docker Desktop / Docker Engine with buildx (bundled with Desktop).
#   - You must be logged in first:   docker login -u <your-dockerhub-user>
#   - Python 3 when publishing either standalone WebDeOb image.
#
# Note: multi-arch builds run the non-native architecture under QEMU emulation,
# so `worker`/`worker-android` (which compile radare2/r2ghidra and unpack JADX)
# can take a while on the emulated arch. `reflutter`/`api`/`web` are quick.

set -euo pipefail

DOCKER_NS="${DOCKER_NS:-algorithmss}"
TAG="${TAG:-latest}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
BUILDER="${BUILDER:-iosdeob-builder}"
IMAGE_PREFIX="iosdeob-"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Services from the full stack, followed by the two standalone images.
ALL_SERVICES=(web api worker worker-android reflutter webdeob webdeob-mcp)

usage() {
  awk 'NR == 1 {next} /^set -euo/ {exit} {print}' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

# ---------- parse args: which services to build ----------
case "${1:-}" in
  -h|--help) usage 0 ;;
esac

if [ "$#" -eq 0 ]; then
  SERVICES=("${ALL_SERVICES[@]}")
else
  SERVICES=()
  for want in "$@"; do
    found=""
    for s in "${ALL_SERVICES[@]}"; do
      [ "$s" = "$want" ] && found="yes" && break
    done
    if [ -z "$found" ]; then
      echo "!! Unknown service: '$want'" >&2
      echo "   Valid services: ${ALL_SERVICES[*]}" >&2
      exit 1
    fi
    SERVICES+=("$want")
  done
fi

# ---------- preflight ----------
if ! command -v docker >/dev/null 2>&1; then
  echo "!! docker is not installed / not on PATH." >&2
  exit 1
fi
if ! docker buildx version >/dev/null 2>&1; then
  echo "!! 'docker buildx' is unavailable. Install/enable it (Docker Desktop ships it)." >&2
  exit 1
fi

# Use the same allowlisted context as the team ZIP. Prepare it only when
# one of the standalone images was selected, and reuse it for both builds.
STANDALONE_DIR=""
for name in "${SERVICES[@]}"; do
  case "$name" in
    webdeob|webdeob-mcp)
      if ! command -v python3 >/dev/null 2>&1; then
        echo "!! Python 3 is required to package the standalone WebDeOb images." >&2
        exit 1
      fi
      STANDALONE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/webdeob-publish.XXXXXX")"
      trap 'rm -rf -- "$STANDALONE_DIR"' EXIT
      python3 "$ROOT_DIR/scripts/package_webdeob.py" "$STANDALONE_DIR/WebDeOb.zip" >/dev/null
      python3 -m zipfile -e "$STANDALONE_DIR/WebDeOb.zip" "$STANDALONE_DIR"
      break
      ;;
  esac
done

# Soft login check: multi-arch builds can only be delivered via --push (they
# can't be --load'ed into the local daemon), so a missing login fails late and
# confusingly. Warn early if we can't find any stored Docker Hub credential.
if ! docker login --help >/dev/null 2>&1; then :; fi
cfg="${DOCKER_CONFIG:-$HOME/.docker}/config.json"
if ! grep -Eq '"(https://index\.docker\.io/v1/|registry-1\.docker\.io)"|"auths"' "$cfg" 2>/dev/null; then
  echo "!! You don't appear to be logged in to Docker Hub."
  echo "   Run:  docker login -u <your-dockerhub-user>"
  echo "   (then re-run this script). Continuing anyway in case creds come from a helper..."
  echo
fi

# ---------- ensure a multi-arch buildx builder ----------
if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  echo "==> Creating buildx builder '$BUILDER' (docker-container driver)"
  docker buildx create --name "$BUILDER" --driver docker-container --use >/dev/null
else
  docker buildx use "$BUILDER"
fi
echo "==> Bootstrapping builder (this also loads QEMU for cross-arch builds)"
docker buildx inspect --bootstrap >/dev/null

# ---------- build + push ----------
echo
echo "Namespace : $DOCKER_NS"
echo "Tag       : $TAG"
echo "Platforms : $PLATFORMS"
echo "Services  : ${SERVICES[*]}"
echo

pushed=()
for name in "${SERVICES[@]}"; do
  ctx="$ROOT_DIR/$name"
  dockerfile="Dockerfile"
  case "$name" in
    webdeob|webdeob-mcp) ctx="$STANDALONE_DIR/WebDeOb" ;;
  esac
  if [ "$name" = "webdeob-mcp" ]; then
    dockerfile="Dockerfile.mcp"
  fi
  image="$DOCKER_NS/${IMAGE_PREFIX}${name}:$TAG"
  if [ ! -f "$ctx/$dockerfile" ]; then
    echo "!! No Dockerfile at $ctx/$dockerfile." >&2
    exit 1
  fi
  echo "==> Building & pushing $image  ($PLATFORMS)"
  docker buildx build \
    --platform "$PLATFORMS" \
    --file "$ctx/$dockerfile" \
    --tag "$image" \
    --push \
    "$ctx"
  pushed+=("$image")
  echo
done

echo "==> Done. Pushed:"
for img in "${pushed[@]}"; do
  echo "     $img"
done
