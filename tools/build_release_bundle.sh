#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.4a}"
TARGET_TRIPLE="${2:-x86_64-unknown-linux-gnu}"
OUTPUT_ROOT="${3:-dist}"

WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$WORKSPACE_ROOT"

case "$TARGET_TRIPLE" in
  x86_64-unknown-linux-gnu)
    ARCH_LABEL="linux-x86_64"
    EXE_SUFFIX=""
    ;;
  x86_64-unknown-linux-musl)
    ARCH_LABEL="linux-x86_64-musl"
    EXE_SUFFIX=""
    ;;
  *)
    ARCH_LABEL="$TARGET_TRIPLE"
    EXE_SUFFIX=""
    ;;
esac

BUNDLE_NAME="duta-release-${VERSION}-${ARCH_LABEL}"
BUNDLE_DIR="${WORKSPACE_ROOT}/${OUTPUT_ROOT}/${BUNDLE_NAME}"
RELEASE_DIR="${WORKSPACE_ROOT}/target/${TARGET_TRIPLE}/release"

if [[ "$TARGET_TRIPLE" == "x86_64-unknown-linux-gnu" && -d "${WORKSPACE_ROOT}/target/release" ]]; then
  RELEASE_DIR="${WORKSPACE_ROOT}/target/release"
fi

PACKAGES=(
  dutad
)

ARTIFACTS=(
  "dutad:dutad${EXE_SUFFIX}:dutad-${VERSION}-${ARCH_LABEL}${EXE_SUFFIX}:bin"
  "dutad:duta-cli${EXE_SUFFIX}:duta-cli-${VERSION}-${ARCH_LABEL}${EXE_SUFFIX}:bin"
  "dutad:dutaminer${EXE_SUFFIX}:dutaminer-${VERSION}-${ARCH_LABEL}${EXE_SUFFIX}:bin"
)

for package in "${PACKAGES[@]}"; do
  if [[ "$TARGET_TRIPLE" == "x86_64-unknown-linux-gnu" ]]; then
    cargo build --release -p "$package"
  else
    cargo build --release --target "$TARGET_TRIPLE" -p "$package"
  fi
done

mkdir -p "$BUNDLE_DIR"
: > "${BUNDLE_DIR}/sha256sums.txt"

for artifact in "${ARTIFACTS[@]}"; do
  IFS=":" read -r package file release_name kind <<< "$artifact"
  source_path="${RELEASE_DIR}/${file}"
  if [[ ! -f "$source_path" ]]; then
    echo "missing_release_artifact: ${file}" >&2
    exit 1
  fi

  dest_path="${BUNDLE_DIR}/${release_name}"
  cp "$source_path" "$dest_path"
  chmod +x "$dest_path" || true

  sha="$(sha256sum "$dest_path" | awk '{print $1}')"
  size="$(wc -c < "$dest_path" | tr -d ' ')"
  printf '%s  %s\n' "$sha" "$release_name" >> "${BUNDLE_DIR}/sha256sums.txt"
done

tar -C "${WORKSPACE_ROOT}/${OUTPUT_ROOT}" -czf "${WORKSPACE_ROOT}/${OUTPUT_ROOT}/${BUNDLE_NAME}.tar.gz" "${BUNDLE_NAME}"

echo "Release bundle ready: ${BUNDLE_DIR}"
