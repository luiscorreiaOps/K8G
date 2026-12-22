#!/usr/bin/env bash
# Packages charts/k8g for a release: chart version and appVersion come from
# the release version and the default image is pointed at the published
# image (optionally pinned by digest). Works on a temporary copy, so the
# chart in the working tree is never modified. Purely local: pushing the
# resulting .tgz is left to the caller (see .github/workflows/release.yaml).
#
# Usage: scripts/package-chart.sh VERSION IMAGE_REPOSITORY [IMAGE_DIGEST] [OUT_DIR]
#   VERSION           SemVer without a leading "v" (a leading "v" is stripped)
#   IMAGE_REPOSITORY  e.g. ghcr.io/example/k8g (image tag is set to VERSION)
#   IMAGE_DIGEST      optional sha256:... pin for the image
#   OUT_DIR           default .cache/chart
set -euo pipefail

cd "$(dirname "$0")/.."

HELM=${HELM:-helm}
version=${1:?usage: package-chart.sh VERSION IMAGE_REPOSITORY [IMAGE_DIGEST] [OUT_DIR]}
version=${version#v}
repository=${2:?usage: package-chart.sh VERSION IMAGE_REPOSITORY [IMAGE_DIGEST] [OUT_DIR]}
digest=${3:-}
out=${4:-.cache/chart}

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] || { echo "package-chart: not a SemVer version: $version" >&2; exit 1; }
[[ "$repository" =~ ^[a-z0-9._/:-]+$ ]] || { echo "package-chart: invalid image repository: $repository" >&2; exit 1; }
[[ -z "$digest" || "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "package-chart: invalid image digest: $digest" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R charts/k8g "$work/k8g"

# Rewrite only the top-level image block so values.yaml comments survive;
# fail if its shape changes.
python3 - "$work/k8g/values.yaml" "$repository" "$version" "$digest" <<'PY'
import re, sys
path, repository, tag, digest = sys.argv[1:5]
text = open(path, encoding="utf-8").read()
pattern = re.compile(r'^image:\n  repository: .*\n  tag: .*\n  digest: .*$', re.M)
if len(pattern.findall(text)) != 1:
    sys.exit("package-chart: expected exactly one top-level image block (repository/tag/digest) in values.yaml")
replacement = f'image:\n  repository: {repository}\n  tag: "{tag}"\n  digest: "{digest}"'
open(path, "w", encoding="utf-8").write(pattern.sub(lambda _: replacement, text))
PY

mkdir -p "$out"
"$HELM" lint --strict "$work/k8g"
"$HELM" package "$work/k8g" --version "$version" --app-version "$version" --destination "$out"
chart="$out/k8g-$version.tgz"

expected="$repository:$version"
[[ -n "$digest" ]] && expected="$repository@$digest"
"$HELM" template k8g "$chart" -n demo | grep -qF "image: \"$expected\"" || { echo "package-chart: rendered chart does not reference $expected" >&2; exit 1; }
echo "package-chart: wrote $chart (image $expected)"
