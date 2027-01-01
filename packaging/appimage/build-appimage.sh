#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

VERSION=""
TARGET_ARCH=""
BIN_DIR="${REPO_ROOT}/target/release"
OUTPUT_DIR="${REPO_ROOT}/dist"
APPIMAGETOOL=""

usage() {
    cat <<'EOF'
Usage: build-appimage.sh [OPTIONS]

Build GetVe-<version>-<arch>.AppImage using appimagetool.

Options:
  --version <ver>       Package version (defaults to workspace version in Cargo.toml)
  --arch <arch>         Target architecture: x86_64 or aarch64 (default: host uname -m)
  --bin-dir <dir>       Directory containing getve and getve-gui binaries (default: target/release)
  --output-dir <dir>    Output directory for the AppImage (default: dist)
  --appimagetool <path> Path to appimagetool executable (default: lookup on PATH)
  -h, --help            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            VERSION="${2:?missing value for --version}"
            shift 2
            ;;
        --arch)
            TARGET_ARCH="${2:?missing value for --arch}"
            shift 2
            ;;
        --bin-dir)
            BIN_DIR="${2:?missing value for --bin-dir}"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="${2:?missing value for --output-dir}"
            shift 2
            ;;
        --appimagetool)
            APPIMAGETOOL="${2:?missing value for --appimagetool}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ -z "${VERSION}" ]; then
    VERSION="$(awk '
        /^\[workspace\.package\]/ { in_section=1; next }
        /^\[/ { in_section=0 }
        in_section && /^version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"/, "")
            gsub(/".*/, "")
            print
            exit
        }
    ' "${REPO_ROOT}/Cargo.toml")"
fi

if [ -z "${VERSION}" ]; then
    echo "error: could not determine version from Cargo.toml; pass --version" >&2
    exit 1
fi

if [ -z "${TARGET_ARCH}" ]; then
    TARGET_ARCH="$(uname -m)"
fi

case "${TARGET_ARCH}" in
    x86_64|amd64)
        TARGET_ARCH="x86_64"
        ;;
    aarch64|arm64)
        TARGET_ARCH="aarch64"
        ;;
    *)
        echo "error: unsupported architecture '${TARGET_ARCH}' (expected x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

if [ -z "${APPIMAGETOOL}" ]; then
    APPIMAGETOOL="$(command -v appimagetool || true)"
fi

if [ -z "${APPIMAGETOOL}" ] || [ ! -x "${APPIMAGETOOL}" ]; then
    echo "error: appimagetool not found or not executable; install it or pass --appimagetool" >&2
    exit 1
fi

for bin_name in getve getve-gui; do
    if [ ! -x "${BIN_DIR}/${bin_name}" ]; then
        echo "error: required binary not found or not executable: ${BIN_DIR}/${bin_name}" >&2
        exit 1
    fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

APPDIR="${WORK_DIR}/GetVe.AppDir"
mkdir -p "${APPDIR}"

install -Dm755 "${REPO_ROOT}/packaging/appimage/AppRun" "${APPDIR}/AppRun"
install -Dm755 "${BIN_DIR}/getve" "${APPDIR}/usr/bin/getve"
install -Dm755 "${BIN_DIR}/getve-gui" "${APPDIR}/usr/bin/getve-gui"
install -Dm644 \
    "${REPO_ROOT}/packaging/desktop/io.github.pedropetrocelli.getve.desktop" \
    "${APPDIR}/usr/share/applications/io.github.pedropetrocelli.getve.desktop"
install -Dm644 \
    "${REPO_ROOT}/packaging/desktop/io.github.pedropetrocelli.getve.desktop" \
    "${APPDIR}/io.github.pedropetrocelli.getve.desktop"
install -Dm644 \
    "${REPO_ROOT}/packaging/desktop/getve.svg" \
    "${APPDIR}/usr/share/icons/hicolor/scalable/apps/io.github.pedropetrocelli.getve.svg"
install -Dm644 \
    "${REPO_ROOT}/packaging/desktop/getve-256.png" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps/io.github.pedropetrocelli.getve.png"
install -Dm644 \
    "${REPO_ROOT}/packaging/desktop/getve-256.png" \
    "${APPDIR}/io.github.pedropetrocelli.getve.png"
ln -s "io.github.pedropetrocelli.getve.png" "${APPDIR}/.DirIcon"
install -Dm644 "${REPO_ROOT}/LICENSE" "${APPDIR}/usr/share/licenses/getve/LICENSE"

mkdir -p "${OUTPUT_DIR}"
OUTPUT_PATH="${OUTPUT_DIR}/GetVe-${VERSION}-${TARGET_ARCH}.AppImage"

ARCH="${TARGET_ARCH}" APPIMAGE_EXTRACT_AND_RUN=1 "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${OUTPUT_PATH}"
chmod 0755 "${OUTPUT_PATH}"

echo "Built ${OUTPUT_PATH}"
