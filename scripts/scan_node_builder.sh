#!/usr/bin/env bash
# Scan node-builder with ci-kit's own scanner, then apply runtime-images'
# time-boxed exceptions (security/scan-exceptions.json, scripts/scan_exceptions.py).
#
# ci-kit runs in report mode so its summary lists every fixable High/Critical
# finding; scan_exceptions.py then fails unless each one is covered by an
# unexpired statement for node-builder's single npm-bundled copy of that package.
# Scanner, database, archive and report errors still fail inside ci-kit.
#
# usage: scan_node_builder.sh <ci-kit-root> <image:sha-tag> <version> <revision>
# Run from the runtime-images source root; CI_GRYPE_IMAGE and CI_GRYPE_DB_CACHE
# pass through to ci-kit when the caller sets them.
set -euo pipefail

kit_root="${1:?ci-kit root is required}"
image="${2:?image is required}"
version="${3:?version is required}"
revision="${4:?revision is required}"
[[ "${revision}" =~ ^[0-9a-f]{40}$ ]]
[ -f "${kit_root}/scripts/image_scan.sh" ]

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/node-builder-scan.XXXXXX")"
trap 'rm -rf -- "${work}"' EXIT
packages="$(
  python3 -c 'import json,sys; print(" ".join(sorted({s["package"] for s in json.load(open(sys.argv[1]))["statements"] if s["image"] == "node-builder"})))' \
    security/scan-exceptions.json
)"

if [ -n "${packages}" ]; then
  # shellcheck disable=SC2086 # one word per package name
  docker run --rm --network none --read-only --user 0:0 \
    --mount "type=bind,source=${PWD}/scripts/locate_npm_packages.mjs,target=/tmp/locate_npm_packages.mjs,readonly" \
    --entrypoint node "${image}" /tmp/locate_npm_packages.mjs / ${packages} \
    > "${work}/inventory.json"
else
  printf '[]\n' > "${work}/inventory.json"
fi

: > "${work}/summary.md"
CI_KIT_ROOT="${kit_root}" \
CI_APP_NAME=node-builder CI_COMMIT_SHA="${revision}" \
CI_DEPLOY_DIR="${PWD}" CI_IMAGE_SCAN_POLICY=report CI_IMAGE_SCAN_VEX_FILE= \
APP_IMAGE="${image}" APP_REVISION="${revision}" APP_VERSION="${version}" \
GITHUB_STEP_SUMMARY="${work}/summary.md" \
  bash "${kit_root}/scripts/image_scan.sh"

markdown_arguments=()
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "${work}/summary.md" >> "${GITHUB_STEP_SUMMARY}"
  markdown_arguments=(--markdown "${GITHUB_STEP_SUMMARY}")
fi
python3 scripts/scan_exceptions.py gate \
  --image node-builder \
  --summary "${work}/summary.md" \
  --inventory "${work}/inventory.json" \
  --target "${image}" \
  --revision "${revision}" \
  "${markdown_arguments[@]}"
