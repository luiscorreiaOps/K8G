#!/usr/bin/env bash
# Cross-compiles the release archives, stages the per-architecture container
# build contexts and writes SHA-256 checksums. Purely local: nothing here
# signs, pushes or publishes anything (see .github/workflows/release.yaml).
#
# Environment (all optional):
#   VERSION             version stamped into `k8g version` (default: git describe, leading "v" stripped)
#   COMMIT              commit stamped into `k8g version` (default: short HEAD)
#   DIST_DIR            output directory (default: .cache/dist)
#   SBOM                CycloneDX SBOM to ship and checksum (default: .cache/sbom/k8g.cdx.json, if present)
#   CLI_PLATFORMS       os/arch pairs for k8g (default: linux, darwin, windows x amd64, arm64)
#   OPERATOR_PLATFORMS  os/arch pairs for k8g-operator and the image (default: linux/amd64 linux/arm64)
#   GO                  go binary (default: go)
set -euo pipefail

cd "$(dirname "$0")/.."

GO=${GO:-go}
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)}
VERSION=${VERSION#v}
COMMIT=${COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}
DIST_DIR=${DIST_DIR:-.cache/dist}
SBOM=${SBOM:-.cache/sbom/k8g.cdx.json}
CLI_PLATFORMS=${CLI_PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}
OPERATOR_PLATFORMS=${OPERATOR_PLATFORMS:-linux/amd64 linux/arm64}

# Both values end up inside -ldflags; keep them to a conservative charset.
for value in "$VERSION" "$COMMIT"; do
  [[ "$value" =~ ^[0-9A-Za-z._+-]+$ ]] || { echo "dist: refusing unsafe version/commit value: $value" >&2; exit 1; }
done

module=$("$GO" list -m)
ldflags="-s -w -X ${module}/internal/cli.Version=${VERSION} -X ${module}/internal/cli.Commit=${COMMIT}"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$@"; }
else
  sha256() { shasum -a 256 "$@"; }
fi

zip_dir() { # zip_dir <output.zip> <dir> <files...>
  local out=$1 dir=$2
  shift 2
  if command -v zip >/dev/null 2>&1; then
    (cd "$dir" && zip -q -X "$out" "$@")
  else
    (cd "$dir" && python3 -m zipfile -c "$out" "$@")
  fi
}

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR/build" "$DIST_DIR/image"
dist_abs=$(cd "$DIST_DIR" && pwd)

build() { # build <cmd> <os> <arch> <outdir>
  local cmd=$1 os=$2 arch=$3 out=$4 ext=""
  [[ "$os" == windows ]] && ext=.exe
  mkdir -p "$out"
  echo "dist: building $cmd $os/$arch"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -ldflags "$ldflags" -o "$out/$cmd$ext" "./cmd/$cmd"
}

package() { # package <name> <os> <dir> -- archives <dir> plus license files
  local name=$1 os=$2 dir=$3
  cp LICENSE NOTICE README.md "$dir/"
  local files
  files=$(cd "$dir" && ls)
  if [[ "$os" == windows ]]; then
    # shellcheck disable=SC2086
    zip_dir "$dist_abs/$name.zip" "$dir" $files
  else
    # shellcheck disable=SC2086
    tar -czf "$dist_abs/$name.tar.gz" -C "$dir" $files
  fi
}

for platform in $CLI_PLATFORMS; do
  os=${platform%/*} arch=${platform#*/}
  dir="$DIST_DIR/build/k8g_${os}_${arch}"
  build k8g "$os" "$arch" "$dir"
  package "k8g_${os}_${arch}" "$os" "$dir"
done

for platform in $OPERATOR_PLATFORMS; do
  os=${platform%/*} arch=${platform#*/}
  dir="$DIST_DIR/build/k8g-operator_${os}_${arch}"
  build k8g-operator "$os" "$arch" "$dir"
  package "k8g-operator_${os}_${arch}" "$os" "$dir"
  if [[ "$os" == linux ]]; then
    # Same layout the root Dockerfile expects from `make image-binary`
    # (bin/image/k8g, bin/image/k8g-operator), one context per architecture.
    ctx="$DIST_DIR/image/linux-$arch"
    mkdir -p "$ctx/bin/image"
    cp Dockerfile "$ctx/Dockerfile"
    cp "$dir/k8g-operator" "$ctx/bin/image/k8g-operator"
    if [[ -f "$DIST_DIR/build/k8g_linux_${arch}/k8g" ]]; then
      cp "$DIST_DIR/build/k8g_linux_${arch}/k8g" "$ctx/bin/image/k8g"
    else
      build k8g linux "$arch" "$ctx/bin/image"
    fi
  fi
done

artifacts=()
for f in "$DIST_DIR"/*.tar.gz "$DIST_DIR"/*.zip; do
  [[ -e "$f" ]] && artifacts+=("$(basename "$f")")
done
if [[ -f "$SBOM" ]]; then
  cp "$SBOM" "$DIST_DIR/k8g.cdx.json"
  artifacts+=(k8g.cdx.json)
fi
(cd "$DIST_DIR" && sha256 "${artifacts[@]}" > checksums.txt)
echo "dist: wrote $DIST_DIR/checksums.txt (version $VERSION, commit $COMMIT):"
cat "$DIST_DIR/checksums.txt"
