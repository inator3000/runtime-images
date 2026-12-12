#!/usr/bin/env bash
# Install the pinned crane release binary at <destination>, checked by digest.
# Usage: install_crane.sh <destination>
set -euo pipefail

version=v0.22.1
archive=go-containerregistry_Linux_x86_64.tar.gz
sha256=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0
destination="${1:?destination path is required}"

[ ! -e "${destination}" ] || { echo "${destination} already exists" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --max-filesize $((64 * 1024 * 1024)) \
  --output "${work}/${archive}" \
  "https://github.com/google/go-containerregistry/releases/download/${version}/${archive}"
printf '%s  %s\n' "${sha256}" "${work}/${archive}" | sha256sum --check --strict --quiet
tar -xzf "${work}/${archive}" -C "${work}" crane
install -m 0755 "${work}/crane" "${destination}"
"${destination}" version
