#!/bin/sh
# Installs the latest corvex release, and the xray engine binary if missing.
set -eu

CORVEX_REPO="jLAM-ERR/corvex"
XRAY_REPO="XTLS/Xray-core"
INSTALL_DIR="/usr/local/bin"
GEO_ASSET_DIR="/usr/local/share/xray"

err() {
  printf 'Error: %s\n' "$1" >&2
}

warn() {
  printf 'Warning: %s\n' "$1" >&2
}

# curl with retries: a single TLS handshake timeout must not abort the whole
# install (shell loop instead of --retry-all-errors, which needs curl >= 7.71).
fetch() {
  _fetch_attempt=1
  while ! curl -fsSL --connect-timeout 15 "$@"; do
    if [ "$_fetch_attempt" -ge 3 ]; then
      return 1
    fi
    warn "download failed (attempt ${_fetch_attempt}/3), retrying in 2s..."
    _fetch_attempt=$((_fetch_attempt + 1))
    sleep 2
  done
}

corvex_manual_hint() {
  printf 'Manual install: download the corvex release for your platform from https://github.com/%s/releases/latest, extract the archive, and copy the "corvex" binary into your PATH (e.g. %s).\n' "$CORVEX_REPO" "$INSTALL_DIR" >&2
}

xray_manual_hint() {
  printf 'Manual install: download the Xray release for your platform from https://github.com/%s/releases/latest, extract the archive, and copy the "xray" binary into your PATH (e.g. %s).\n' "$XRAY_REPO" "$INSTALL_DIR" >&2
}

xray_dat_manual_hint() {
  printf 'Manual install: extract geoip.dat and geosite.dat from the Xray release archive (https://github.com/%s/releases/latest) and copy them into %s (used only when XRAY_LOCATION_ASSET is not already set).\n' "$XRAY_REPO" "$GEO_ASSET_DIR" >&2
}

unsupported_platform() {
  err "unsupported platform: $1"
  err "Build from source instead: cargo build --release (see README)"
  exit 1
}

require_sudo() {
  hint="$1"
  if ! command -v sudo >/dev/null 2>&1; then
    err "sudo is required to write to ${INSTALL_DIR} but was not found"
    "$hint"
    exit 1
  fi
}

install_binary() {
  src="$1"
  name="$2"
  hint="$3"
  dest="${INSTALL_DIR}/${name}"
  if [ ! -d "$INSTALL_DIR" ]; then
    if [ -w "$(dirname "$INSTALL_DIR")" ]; then
      mkdir -p "$INSTALL_DIR"
    else
      require_sudo "$hint"
      sudo mkdir -p "$INSTALL_DIR"
    fi
  fi
  if [ -w "$INSTALL_DIR" ]; then
    install -m 755 "$src" "$dest"
  else
    require_sudo "$hint"
    echo "Root privileges are required to write to ${INSTALL_DIR}; requesting sudo..." >&2
    sudo install -m 755 "$src" "$dest"
  fi
}

# Best-effort install of a geo data file; non-fatal on failure (callers must warn, not exit).
install_dat_file() {
  src="$1"
  name="$2"
  dest="${GEO_ASSET_DIR}/${name}"
  if [ ! -d "$GEO_ASSET_DIR" ]; then
    if [ -w "$(dirname "$GEO_ASSET_DIR")" ]; then
      mkdir -p "$GEO_ASSET_DIR" || return 1
    elif command -v sudo >/dev/null 2>&1; then
      sudo mkdir -p "$GEO_ASSET_DIR" || return 1
    else
      return 1
    fi
  fi
  if [ -w "$GEO_ASSET_DIR" ]; then
    install -m 644 "$src" "$dest" || return 1
  elif command -v sudo >/dev/null 2>&1; then
    sudo install -m 644 "$src" "$dest" || return 1
  else
    return 1
  fi
}

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64) XRAY_ASSET="Xray-macos-arm64-v8a.zip" ;;
      *) unsupported_platform "macOS architecture ${ARCH} (Apple Silicon required, use a native arm64 shell)" ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64) XRAY_ASSET="Xray-linux-64.zip" ;;
      aarch64|arm64) unsupported_platform "Linux aarch64 (corvex does not publish an aarch64 Linux build)" ;;
      *) unsupported_platform "Linux architecture ${ARCH} (corvex install.sh supports x86_64 only)" ;;
    esac
    ;;
  *) unsupported_platform "operating system ${OS} (corvex install.sh supports macOS and Linux only)" ;;
esac

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "Fetching latest corvex release info..."
API_URL="https://api.github.com/repos/${CORVEX_REPO}/releases/latest"
# download to a file rather than a variable: a retried attempt would append to
# partial output captured from the failed one
if ! fetch -o "${WORKDIR}/release.json" "$API_URL"; then
  err "failed to reach GitHub API for ${CORVEX_REPO}"
  corvex_manual_hint
  exit 1
fi

TAG="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "${WORKDIR}/release.json" | head -n 1)"
if [ -z "$TAG" ]; then
  err "could not determine latest corvex release tag"
  corvex_manual_hint
  exit 1
fi
VERSION="${TAG#v}"

case "$OS" in
  Darwin)
    CORVEX_ASSET="corvex-${VERSION}-darwin-arm64.tar.gz"
    # main can advance before the new tag is published.
    if grep -Fq "corvex-${VERSION}-darwin-universal.tar.gz" "${WORKDIR}/release.json"; then
      CORVEX_ASSET="corvex-${VERSION}-darwin-universal.tar.gz"
    fi
    ;;
  Linux) CORVEX_ASSET="corvex-${VERSION}-linux-x86_64.tar.gz" ;;
esac

CORVEX_URL="https://github.com/${CORVEX_REPO}/releases/download/${TAG}/${CORVEX_ASSET}"

echo "Downloading ${CORVEX_ASSET} (${TAG})..."
if ! fetch -o "${WORKDIR}/${CORVEX_ASSET}" "$CORVEX_URL"; then
  err "failed to download ${CORVEX_ASSET} from ${CORVEX_URL}"
  if [ "$OS" = "Linux" ]; then
    err "Linux binaries are published starting v0.6.0. If ${TAG} predates that, build from source instead: cargo build --release (see README)."
  fi
  corvex_manual_hint
  exit 1
fi

echo "Downloading checksum file ${CORVEX_ASSET}.sha256..."
if ! fetch -o "${WORKDIR}/${CORVEX_ASSET}.sha256" "${CORVEX_URL}.sha256"; then
  err "failed to download checksum file ${CORVEX_ASSET}.sha256"
  corvex_manual_hint
  exit 1
fi

echo "Verifying checksum..."
# the .sha256 file embeds the bare archive name, so verification must run from the same directory
if ! ( cd "$WORKDIR" && case "$OS" in
  Darwin) shasum -a 256 -c "${CORVEX_ASSET}.sha256" ;;
  Linux) sha256sum -c "${CORVEX_ASSET}.sha256" ;;
esac ); then
  err "checksum verification failed for ${CORVEX_ASSET}"
  corvex_manual_hint
  exit 1
fi

echo "Extracting ${CORVEX_ASSET}..."
if ! tar -xzf "${WORKDIR}/${CORVEX_ASSET}" -C "$WORKDIR"; then
  err "failed to extract ${CORVEX_ASSET}"
  corvex_manual_hint
  exit 1
fi

CORVEX_BIN="${WORKDIR}/${CORVEX_ASSET%.tar.gz}/corvex"
if [ ! -f "$CORVEX_BIN" ]; then
  err "corvex binary not found in extracted archive"
  corvex_manual_hint
  exit 1
fi

install_binary "$CORVEX_BIN" "corvex" corvex_manual_hint
echo "corvex installed to ${INSTALL_DIR}/corvex (${TAG})"

XRAY_EXTRACT_DIR="${WORKDIR}/xray-extract"

# Download + extract the Xray release zip into $XRAY_EXTRACT_DIR (idempotent per run).
fetch_xray_archive() {
  [ -f "${XRAY_EXTRACT_DIR}/.fetched" ] && return 0
  XRAY_URL="https://github.com/${XRAY_REPO}/releases/latest/download/${XRAY_ASSET}"
  echo "Downloading xray archive (${XRAY_ASSET})..."
  fetch -o "${WORKDIR}/${XRAY_ASSET}" "$XRAY_URL" || return 1
  mkdir -p "$XRAY_EXTRACT_DIR" || return 1
  unzip -q -o "${WORKDIR}/${XRAY_ASSET}" -d "$XRAY_EXTRACT_DIR" || return 1
  touch "${XRAY_EXTRACT_DIR}/.fetched" || return 1
}

geo_files_present() {
  [ -f "${GEO_ASSET_DIR}/geoip.dat" ] && [ -f "${GEO_ASSET_DIR}/geosite.dat" ]
}

# Best-effort geo data install from an already-fetched archive; warns, never exits.
install_geo_data() {
  GEOIP_FILE="${XRAY_EXTRACT_DIR}/geoip.dat"
  GEOSITE_FILE="${XRAY_EXTRACT_DIR}/geosite.dat"
  if [ -f "$GEOIP_FILE" ] && [ -f "$GEOSITE_FILE" ] \
    && install_dat_file "$GEOIP_FILE" "geoip.dat" \
    && install_dat_file "$GEOSITE_FILE" "geosite.dat"; then
    echo "geo data files installed to ${GEO_ASSET_DIR}"
  else
    warn "failed to install geoip.dat/geosite.dat to ${GEO_ASSET_DIR} (geosite:/geoip: routing rules need XRAY_LOCATION_ASSET set some other way)"
    xray_dat_manual_hint
  fi
}

if command -v xray >/dev/null 2>&1; then
  echo "xray already installed at $(command -v xray); skipping binary install."
  # Earlier installer versions did not ship geo data files — top them up when missing.
  if ! geo_files_present; then
    echo "Geo data files missing from ${GEO_ASSET_DIR}; installing (geoip.dat, geosite.dat)..."
    if ! command -v unzip >/dev/null 2>&1; then
      warn "unzip not found — cannot extract geo data files"
      xray_dat_manual_hint
    elif ! fetch_xray_archive; then
      warn "failed to download or extract ${XRAY_ASSET} for geo data files"
      xray_dat_manual_hint
    else
      install_geo_data
    fi
  fi
else
  if ! command -v unzip >/dev/null 2>&1; then
    err "unzip is required to install xray but was not found"
    err "install unzip via your package manager, then re-run this script"
    xray_manual_hint
    exit 1
  fi

  if ! fetch_xray_archive; then
    err "failed to download or extract ${XRAY_ASSET}"
    xray_manual_hint
    exit 1
  fi

  XRAY_BIN="${XRAY_EXTRACT_DIR}/xray"
  if [ ! -f "$XRAY_BIN" ]; then
    err "xray binary not found in extracted archive"
    xray_manual_hint
    exit 1
  fi

  install_binary "$XRAY_BIN" "xray" xray_manual_hint
  echo "xray installed to ${INSTALL_DIR}/xray"

  echo "Installing geo data files (geoip.dat, geosite.dat)..."
  install_geo_data
fi
