#!/usr/bin/env bash
# build.sh - Build stripped cross-platform Go relay binaries into relay-go/dist/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="${SCRIPT_DIR}/dist"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

TARGETS=(
    "linux/amd64"
    "linux/arm64"
    "windows/amd64"
    "darwin/amd64"
    "darwin/arm64"
)

cd "${SCRIPT_DIR}"

for target in "${TARGETS[@]}"; do
    goos="${target%/*}"
    goarch="${target#*/}"
    out_name="armadillo-relay-${goos}-${goarch}"
    if [[ "${goos}" == "windows" ]]; then
        out_name="${out_name}.exe"
    fi
    echo "Building ${out_name} (${goos}/${goarch})..."
    CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
        go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/${out_name}" .
done

(
    cd "${DIST_DIR}"
    sha256sum armadillo-relay-* > SHA256SUMS.txt
)

echo "Built release artifacts in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
