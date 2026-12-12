#!/usr/bin/env bash
# Copy released base images, unchanged, to their public GHCR repositories.
#
# Usage: copy_to_ghcr.sh <registry>/inator3000/<name>:<tag>@sha256:<digest> ...
#
# Only python-runtime, python-builder and node-builder are copied; any other
# name is refused. Each reference must be the exact released index: its source
# tag must still resolve to that digest. The copy is byte-for-byte, so the GHCR
# index has the same digest and carries the same platform and BuildKit
# attestation manifests (SLSA provenance, SPDX SBOM). Cosign attachments of
# that digest (`sha256-<hex>.sig`, `.att`, `.sbom`) are copied under the same
# tag, so `cosign verify-attestation --key security/cosign.pub` works on GHCR
# exactly as it does on the source registry. After the copy every manifest is
# read back from GHCR and must hash to the digest it was copied as.
#
# Environment:
#   CRANE                 crane binary (pinned by the caller)
#   GHCR_USER, GHCR_TOKEN GHCR account and classic PAT (write:packages); when
#                         either is empty nothing is copied and a notice says so
#   SOURCE_REGISTRY_USER, SOURCE_REGISTRY_PASSWORD
#                         read access to the source registry (optional)
#   SOURCE_REGISTRY       source registry host (default gitea.misaka.ai)
#   GHCR_REGISTRY         destination registry host (default ghcr.io)
set -euo pipefail

source_registry="${SOURCE_REGISTRY:-gitea.misaka.ai}"
target_registry="${GHCR_REGISTRY:-ghcr.io}"
crane="${CRANE:?CRANE must name the pinned crane binary}"
owner=inator3000
allowed_names=" python-runtime python-builder node-builder "

[ "$#" -gt 0 ] || { echo "at least one image reference is required" >&2; exit 2; }

if [ -z "${GHCR_USER:-}" ] || [ -z "${GHCR_TOKEN:-}" ]; then
  echo "::notice::GHCR_USER or GHCR_TOKEN is not set; nothing copied to ${target_registry}"
  exit 0
fi

references=()
for reference in "$@"; do
  pattern="^${source_registry//./\\.}/${owner}/([a-z0-9-]+):([A-Za-z0-9][A-Za-z0-9._-]{0,127})@(sha256:[0-9a-f]{64})$"
  if [[ ! "${reference}" =~ ${pattern} ]]; then
    echo "refusing ${reference}: not ${source_registry}/${owner}/<name>:<tag>@sha256:<digest>" >&2
    exit 2
  fi
  name="${BASH_REMATCH[1]}"
  case "${allowed_names}" in
    *" ${name} "*) ;;
    *) echo "refusing ${reference}: ${name} is not copied to GHCR" >&2; exit 2 ;;
  esac
  references+=("${reference}")
done

work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
export DOCKER_CONFIG="${work}/docker"
mkdir -m 700 "${DOCKER_CONFIG}"
# Credentials go through stdin into this run's own config, never argv or logs.
printf '%s' "${GHCR_TOKEN}" \
  | "${crane}" auth login "${target_registry}" -u "${GHCR_USER}" --password-stdin >/dev/null 2>&1 \
  || { echo "GHCR login failed" >&2; exit 1; }
if [ -n "${SOURCE_REGISTRY_USER:-}" ] && [ -n "${SOURCE_REGISTRY_PASSWORD:-}" ]; then
  printf '%s' "${SOURCE_REGISTRY_PASSWORD}" \
    | "${crane}" auth login "${source_registry}" -u "${SOURCE_REGISTRY_USER}" --password-stdin >/dev/null 2>&1 \
    || { echo "source registry login failed" >&2; exit 1; }
fi
unset GHCR_TOKEN SOURCE_REGISTRY_PASSWORD

# require_same <reference> <digest>: the manifest stored at reference hashes to digest.
require_same() {
  local actual
  actual="sha256:$("${crane}" manifest "$1" | sha256sum | cut -d' ' -f1)"
  if [ "${actual}" != "$2" ]; then
    echo "$1 holds ${actual}, expected $2" >&2
    exit 1
  fi
}

for reference in "${references[@]}"; do
  digest="${reference##*@}"
  tagged="${reference%@*}"
  tag="${tagged##*:}"
  repository="${tagged%:*}"
  name="${repository##*/}"
  target="${target_registry}/${owner}/${name}"

  resolved="$("${crane}" digest "${tagged}")"
  if [ "${resolved}" != "${digest}" ]; then
    echo "refusing ${reference}: ${tagged} now resolves to ${resolved}" >&2
    exit 1
  fi
  require_same "${repository}@${digest}" "${digest}"

  # A released tag never moves on GHCR either. Only "does not exist" lets the
  # copy create it; any other lookup failure stops before anything is written.
  if existing="$("${crane}" digest "${target}:${tag}" 2>"${work}/lookup.err")"; then
    if [ "${existing}" != "${digest}" ]; then
      echo "${target}:${tag} already holds ${existing}; a released tag never moves" >&2
      exit 1
    fi
  elif ! grep -qE 'MANIFEST_UNKNOWN|NAME_UNKNOWN|404 Not Found' "${work}/lookup.err"; then
    echo "could not look up ${target}:${tag}; nothing copied" >&2
    exit 1
  fi
  "${crane}" copy "${repository}@${digest}" "${target}:${tag}"
  require_same "${target}:${tag}" "${digest}"
  # Every child (the platform image and the attestation manifest) by digest.
  "${crane}" manifest "${repository}@${digest}" \
    | python3 -I -c 'import json, sys; [print(m["digest"]) for m in json.load(sys.stdin).get("manifests", [])]' \
    > "${work}/children"
  while read -r child; do
    [[ "${child}" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "bad child digest" >&2; exit 1; }
    require_same "${target}@${child}" "${child}"
  done < "${work}/children"

  attachments=0
  "${crane}" ls "${repository}" > "${work}/tags"
  for suffix in sig att sbom; do
    attachment="sha256-${digest#sha256:}.${suffix}"
    grep -qxF "${attachment}" "${work}/tags" || continue
    attachment_digest="$("${crane}" digest "${repository}:${attachment}")"
    "${crane}" copy "${repository}:${attachment}" "${target}:${attachment}"
    require_same "${target}:${attachment}" "${attachment_digest}"
    attachments=$((attachments + 1))
  done
  echo "copied ${name}:${tag}@${digest} to ${target} with ${attachments} cosign attachment(s)"
done
