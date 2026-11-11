#!/usr/bin/env bash
# Builds the panel for Debian/Ubuntu servers into release/x-ui-linux-<arch>.tar.gz
# (plus a .sha256), the archive install-debian.sh installs.
#
#   scripts/build-debian.sh            # inside Docker (debian:bookworm), target amd64
#   scripts/build-debian.sh --arch arm64  # same, for arm64 servers
#   scripts/build-debian.sh --native   # on a Debian/Ubuntu host with Go, Node, gcc and musl-tools
#
# The binary is linked statically against musl (like the official release), so
# it runs on any Debian/Ubuntu regardless of the glibc version of the build host.
set -Eeuo pipefail

XRAY_VERSION="${XRAY_VERSION:-v26.10.31}"
DOCKER_IMAGE="${DOCKER_IMAGE:-debian:bookworm}"

red=$'\033[0;31m'
green=$'\033[0;32m'
yellow=$'\033[0;33m'
plain=$'\033[0m'

die() {
    echo "${red}error:${plain} $*" >&2
    exit 1
}
info() { echo "${green}==>${plain} $*"; }

usage() {
    cat << 'EOF'
Usage: scripts/build-debian.sh [--arch amd64|arm64] [--out DIR] [--native]

  --arch ARCH   target CPU: amd64 (default) or arm64
  --out DIR     where the archive is written (default: <repo>/release)
  --native      build on this machine instead of in a Docker container; it must
                be Linux of the same CPU as --arch, with Go, Node, npm, gcc,
                musl-tools, curl, unzip and tar installed

Environment: XRAY_VERSION (default v26.10.31), DOCKER_IMAGE (default debian:bookworm).
EOF
}

ARCH="amd64"
OUT_DIR=""
MODE="docker"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --out)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        --native)
            MODE="native"
            shift
            ;;
        --in-container)
            MODE="in-container"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done
case "$ARCH" in
    amd64 | arm64) ;;
    *) die "unsupported --arch '$ARCH' (use amd64 or arm64)" ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/release}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# ---------------------------------------------------------------------------
# Docker mode: run this script inside a clean Debian container. The source is
# copied, never built in place, so the host's node_modules and internal/web/dist
# stay untouched (the container's native modules would break a macOS checkout).
# ---------------------------------------------------------------------------
if [[ "$MODE" == "docker" ]]; then
    command -v docker > /dev/null 2>&1 || die "docker not found; install it or use --native on a Debian/Ubuntu host"
    docker info > /dev/null 2>&1 || die "the Docker daemon is not running"
    info "Building linux/$ARCH in $DOCKER_IMAGE (first run downloads Go, Node and modules)"
    docker run --rm --platform "linux/$ARCH" \
        -v "$REPO_ROOT":/src:ro \
        -v "$OUT_DIR":/out \
        -v "xui-build-go-$ARCH":/root/go \
        -v "xui-build-npm-$ARCH":/root/.npm \
        -e XRAY_VERSION="$XRAY_VERSION" \
        -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
        "$DOCKER_IMAGE" \
        bash /src/scripts/build-debian.sh --in-container --arch "$ARCH" --out /out
    info "Done: $OUT_DIR/x-ui-linux-$ARCH.tar.gz"
    exit 0
fi

# ---------------------------------------------------------------------------
# Toolchain. In the container it is installed here; natively it must exist.
# ---------------------------------------------------------------------------
[[ "$(uname -s)" == "Linux" ]] || die "native builds need Linux; run without --native to build in Docker"

case "$(uname -m)" in
    x86_64) HOST_ARCH="amd64" ;;
    aarch64 | arm64) HOST_ARCH="arm64" ;;
    *) HOST_ARCH="$(uname -m)" ;;
esac
[[ "$HOST_ARCH" == "$ARCH" ]] || die "this host is $HOST_ARCH but --arch is $ARCH; cross-compiling is not supported (use the Docker mode)"

case "$ARCH" in
    amd64)
        GO_ARCH="amd64"
        NODE_ARCH="x64"
        XRAY_ZIP="Xray-linux-64.zip"
        ;;
    arm64)
        GO_ARCH="arm64"
        NODE_ARCH="arm64"
        XRAY_ZIP="Xray-linux-arm64-v8a.zip"
        ;;
esac

if [[ "$MODE" == "in-container" ]]; then
    SRC="/src"
    WORK="/build"
    info "Installing build dependencies"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        build-essential musl-tools ca-certificates curl unzip tar xz-utils git > /dev/null

    GO_WANT="$(awk '/^go [0-9]/ {print $2; exit}' "$SRC/go.mod")"
    info "Installing Go $GO_WANT"
    curl -fsSL --retry 5 "https://go.dev/dl/go${GO_WANT}.linux-${GO_ARCH}.tar.gz" | tar -C /usr/local -xz
    export PATH="/usr/local/go/bin:$PATH"

    NODE_MAJOR="$(tr -dc '0-9' < "$SRC/.nvmrc")"
    NODE_DIST="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
    NODE_FILE="$(curl -fsSL --retry 5 "$NODE_DIST/SHASUMS256.txt" | awk -v a="linux-${NODE_ARCH}.tar.xz" '$2 ~ a"$" {print $2; exit}')"
    [[ -n "$NODE_FILE" ]] || die "could not resolve a Node $NODE_MAJOR build for $NODE_ARCH"
    info "Installing ${NODE_FILE%.tar.xz}"
    curl -fsSL --retry 5 "$NODE_DIST/$NODE_FILE" | tar -C /usr/local --strip-components=1 -xJ

    info "Copying the source"
    rm -rf "$WORK"
    mkdir -p "$WORK"
    tar -C "$SRC" \
        --exclude=./.git --exclude=./release --exclude=./bin --exclude=./docs \
        --exclude='./frontend/node_modules' --exclude='./internal/web/dist' \
        -cf - . | tar -C "$WORK" -xf -
else
    SRC="$REPO_ROOT"
    WORK="$REPO_ROOT"
    for tool in go node npm curl unzip tar musl-gcc; do
        command -v "$tool" > /dev/null 2>&1 || die "'$tool' is required for --native builds (apt-get install build-essential musl-tools curl unzip tar; Go and Node from go.dev and nodejs.org)"
    done
    info "Native build: $(go version), node $(node -v)"
fi

# ---------------------------------------------------------------------------
# Frontend, then the Go binary (the binary embeds internal/web/dist).
# ---------------------------------------------------------------------------
info "Building the frontend"
(cd "$WORK/frontend" && npm ci --no-audit --no-fund && npm run build)

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/x-ui/bin"

info "Building the panel binary (static, musl)"
(
    cd "$WORK"
    export CGO_ENABLED=1 CC=musl-gcc CGO_CFLAGS="-D_LARGEFILE64_SOURCE"
    go build -trimpath -buildvcs=false \
        -ldflags "-w -s -linkmode external -extldflags '-static'" \
        -o "$STAGE/x-ui/x-ui" .
)
if ldd "$STAGE/x-ui/x-ui" 2>&1 | grep -qv -e 'not a dynamic' -e 'statically linked'; then
    die "the panel binary is not static"
fi

# ---------------------------------------------------------------------------
# Runtime files: Xray, geo data, the MTProto sidecar, service unit, CLI.
# ---------------------------------------------------------------------------
fetch() { curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 "$@"; }

info "Downloading Xray $XRAY_VERSION and geo data"
(
    cd "$STAGE/x-ui/bin"
    fetch -o xray.zip "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ZIP}"
    unzip -q -o xray.zip xray
    rm -f xray.zip
    mv xray "xray-linux-${ARCH}"
    fetch -o geoip.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
    fetch -o geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat
    fetch -o geoip_IR.dat https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat
    fetch -o geosite_IR.dat https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat
    fetch -o geoip_RU.dat https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat
    fetch -o geosite_RU.dat https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat
)

info "Downloading mtg-multi (MTProto sidecar)"
MTG_TAG="$(curl -sf --retry 5 -o /dev/null -w '%{redirect_url}' https://github.com/mhsanaei/mtg-multi/releases/latest | sed -n 's#.*/releases/tag/##p')"
[[ -n "$MTG_TAG" ]] || die "could not resolve the latest mtg-multi release"
MTG_PKG="mtg-multi-${MTG_TAG#v}-linux-${ARCH}"
(
    cd "$STAGE/x-ui/bin"
    fetch -o mtg.tar.gz "https://github.com/mhsanaei/mtg-multi/releases/download/${MTG_TAG}/${MTG_PKG}.tar.gz"
    tar -xzf mtg.tar.gz
    mv "${MTG_PKG}/mtg-multi" "mtg-linux-${ARCH}"
    rm -rf "${MTG_PKG}" mtg.tar.gz
)

cp "$SRC/x-ui.sh" "$SRC/x-ui.service.debian" "$STAGE/x-ui/"
chmod +x "$STAGE/x-ui/x-ui" "$STAGE/x-ui/x-ui.sh" "$STAGE/x-ui/bin/xray-linux-${ARCH}" "$STAGE/x-ui/bin/mtg-linux-${ARCH}"

# ---------------------------------------------------------------------------
# Package.
# ---------------------------------------------------------------------------
ARCHIVE="x-ui-linux-${ARCH}.tar.gz"
info "Packaging $ARCHIVE"
tar -C "$STAGE" -czf "$OUT_DIR/$ARCHIVE" x-ui
(cd "$OUT_DIR" && sha256sum "$ARCHIVE" > "$ARCHIVE.sha256")
if [[ -n "${HOST_UID:-}" ]]; then
    chown "$HOST_UID:${HOST_GID:-$HOST_UID}" "$OUT_DIR/$ARCHIVE" "$OUT_DIR/$ARCHIVE.sha256"
fi

echo
echo "${green}Built:${plain} $OUT_DIR/$ARCHIVE ($(du -h "$OUT_DIR/$ARCHIVE" | cut -f1))"
echo "Copy it and scripts/install-debian.sh to the server, then: sudo ./install-debian.sh"
