#!/usr/bin/env bash
set -euo pipefail

image_id="${1:?exact signer image ID is required}"
source_root="${2:?source root is required}"
bundle_root="${3:?bundle root is required}"
shift 3

[[ "${image_id}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "signer tool image must be an exact local image ID" >&2
  exit 1
}
[ -d "${source_root}" ] && [ ! -L "${source_root}" ] || {
  echo "signer source root is unsafe" >&2
  exit 1
}
[ -d "${bundle_root}" ] && [ ! -L "${bundle_root}" ] || {
  echo "signer bundle root is unsafe" >&2
  exit 1
}
source_root="$(realpath -e -- "${source_root}")"
bundle_root="$(realpath -e -- "${bundle_root}")"

docker run --rm \
  --cap-drop ALL \
  --cpus 1 \
  --memory 1g \
  --memory-swap 1g \
  --pids-limit 64 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --user "$(id -u):$(id -g)" \
  --entrypoint /usr/local/bin/python3 \
  -v "${source_root}:/source:ro" \
  -v "${bundle_root}:/bundle:rw" \
  "${image_id}" \
  /source/scripts/signer_bundle.py "$@"
