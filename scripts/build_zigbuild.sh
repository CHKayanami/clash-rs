#!/usr/bin/env bash
set -euo pipefail

BUILD_COMMAND=build
if [[ "${USE_ZIGBUILD}" == "true" ]]; then
  BUILD_COMMAND=zigbuild
  export MAKEFLAGS="CC_MM="
fi

if [[ -n "${CLASH_MSVC_BIN:-}" ]]; then
  export PATH="$(cygpath -u "${CLASH_MSVC_BIN}"):${PATH}"
fi

FEATURES="${VARIANT}"
if [[ -n "${EXTRA_FEATURES}" ]]; then
  FEATURES+=",${EXTRA_FEATURES}"
fi

echo "Building ${TARGET} (${FEATURES})"
cargo +stable "${BUILD_COMMAND}" --locked --release \
  --target "${TARGET}" -F "${FEATURES}" -p clash-rs

EXE_PATH="target/${TARGET}/release/${BINARY_NAME}"
if [[ "${PACKAGE_SUFFIX:-}" == "-static-crt" ]]; then
  imports="$(llvm-readobj --coff-imports "${EXE_PATH}")"
  if grep -Ei '^[[:space:]]+Name: (msvcp[0-9]|vcruntime[0-9]|concrt[0-9]|ucrtbase\.|api-ms-win-crt-)' <<<"${imports}" >&2; then
    echo "Static CRT build imports a CRT DLL" >&2
    exit 1
  fi
fi

PKG_NAME="clash-rs-${VARIANT}-${TARGET}${PACKAGE_SUFFIX:-}"
STAGING_DIR="dist/${VARIANT}/${PKG_NAME}"
mkdir -p "${STAGING_DIR}"
cp "${EXE_PATH}" "${STAGING_DIR}/"
cp README.md LICENSE "${STAGING_DIR}/"

(
  cd "dist/${VARIANT}"
  case "${ARCHIVE_EXT}" in
    zip) 7z a -tzip "${PKG_NAME}.zip" "${PKG_NAME}" ;;
    tar.gz) tar -czf "${PKG_NAME}.tar.gz" "${PKG_NAME}" ;;
    *) echo "Unsupported archive extension: ${ARCHIVE_EXT}" >&2; exit 1 ;;
  esac
)
