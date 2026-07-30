#!/usr/bin/env bash
set -euo pipefail

image="${1:?exact runtime image is required}"
immutable_tag="${2:?immutable runtime tag is required}"
predicate="${3:?OpenVEX predicate is required}"
public_key="${4:?Cosign public key is required}"
cosign_image="${5:?Cosign image is required}"
ci_kit_root="${6:?ci-kit root is required}"

exact_image_pattern='^[a-z0-9][a-z0-9.:/_-]*/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$'
immutable_tag_pattern='^[a-z0-9][a-z0-9.:/_-]*/[a-z0-9][a-z0-9._/-]*:[0-9]+\.[0-9]+\.[0-9]+-r[1-9][0-9]*$'
cosign_image_pattern='^gcr\.io/projectsigstore/cosign:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$'
[[ "${image}" =~ ${exact_image_pattern} ]] || {
  echo "runtime image must be an exact digest reference" >&2
  exit 1
}
[[ "${immutable_tag}" =~ ${immutable_tag_pattern} ]] || {
  echo "runtime tag must be immutable" >&2
  exit 1
}
[[ "${cosign_image}" =~ ${cosign_image_pattern} ]] || {
  echo "Cosign image must be the digest-pinned official image" >&2
  exit 1
}
image_repository="${image%@sha256:*}"
tag_repository="${immutable_tag%:*}"
[ "${image_repository}" = "${tag_repository}" ] || {
  echo "runtime image and tag repositories do not match" >&2
  exit 1
}
[ "${image_repository}" = "gitea.misaka.ai/inator3000/python-runtime" ] || {
  echo "runtime attestation repository is not trusted" >&2
  exit 1
}
case "${REGISTRY_USER:-}${REGISTRY_PASSWORD:-}${COSIGN_PASSWORD:-}" in
  *$'\n'*|*$'\r'*)
    echo "attestation credentials contain an unsupported newline" >&2
    exit 1
    ;;
esac
[ -n "${REGISTRY_USER:-}" ] \
  && [ -n "${REGISTRY_PASSWORD:-}" ] \
  && [ -n "${COSIGN_PRIVATE_KEY:-}" ] \
  && [ -n "${COSIGN_PASSWORD:-}" ] || {
  echo "registry and Cosign signing credentials are required" >&2
  exit 1
}
[ -f "${ci_kit_root}/scripts/registry_manifest_digest.py" ] || {
  echo "pinned ci-kit digest parser is unavailable" >&2
  exit 1
}
registry_user="${REGISTRY_USER}"
registry_password="${REGISTRY_PASSWORD}"
cosign_private_key="${COSIGN_PRIVATE_KEY}"
cosign_password="${COSIGN_PASSWORD}"
unset REGISTRY_USER REGISTRY_PASSWORD COSIGN_PRIVATE_KEY COSIGN_PASSWORD
for trusted_file in "${predicate}" "${public_key}"; do
  [ ! -L "${trusted_file}" ] && [ -f "${trusted_file}" ] || {
    echo "attestation input must be a regular non-symlink file" >&2
    exit 1
  }
  size="$(stat -c '%s' -- "${trusted_file}")"
  [[ "${size}" =~ ^[0-9]+$ ]] && [ "${size}" -le 1048576 ] || {
    echo "attestation input exceeds the 1 MiB safety limit" >&2
    exit 1
  }
done

registry="${image_repository%%/*}"
registry_path="${image_repository#*/}"
image_digest="${image##*@}"
attachment_tag="${image_digest/:/-}.att"
temporary_root="${RUNNER_TEMP:-/tmp}"
[[ "${temporary_root}" == /* && -d "${temporary_root}" ]] || {
  echo "runner temporary directory is unavailable" >&2
  exit 1
}
temporary_directory="$(
  mktemp -d "${temporary_root%/}/runtime-attestation.XXXXXX"
)"
docker_config="${temporary_directory}/docker"
netrc="${temporary_directory}/netrc"
headers="${temporary_directory}/headers"
verification="${temporary_directory}/verification.jsonl"
signing_log="${temporary_directory}/signing.log"
derived_public_key="${temporary_directory}/derived-cosign.pub"
secret_directory="${temporary_directory}/secret"
input_directory="${temporary_directory}/input"
cleanup() {
  find "${temporary_directory}" -type f -exec shred -u -- {} + \
    >/dev/null 2>&1 || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT INT TERM
umask 077
mkdir -m 700 -- "${docker_config}" "${secret_directory}" "${input_directory}"
printf '%s' "${cosign_private_key}" > "${secret_directory}/cosign.key"
unset cosign_private_key
cp -- "${predicate}" "${input_directory}/openvex.json"
cp -- "${public_key}" "${input_directory}/cosign.pub"
chmod 400 -- "${secret_directory}/cosign.key"
chmod 444 -- "${input_directory}/openvex.json" "${input_directory}/cosign.pub"
printf 'machine %s\nlogin %s\npassword %s\n' \
  "${registry}" "${registry_user}" "${registry_password}" > "${netrc}"

if ! printf '%s' "${registry_password}" \
  | DOCKER_CONFIG="${docker_config}" docker login \
      --username "${registry_user}" \
      --password-stdin \
      "${registry}" >/dev/null; then
  echo "registry login failed" >&2
  exit 1
fi
unset registry_user registry_password

accept_header='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'
registry_digest() {
  python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
    --headers "${headers}"
}
head_manifest() {
  local reference="$1"
  : > "${headers}"
  curl --silent --show-error --output /dev/null \
    --dump-header "${headers}" --write-out '%{http_code}' --head \
    --netrc-file "${netrc}" --header "Accept: ${accept_header}" \
    "https://${registry}/v2/${registry_path}/manifests/${reference}"
}

tag_status="$(head_manifest "${immutable_tag##*:}")"
[ "${tag_status}" = 200 ] || {
  echo "immutable runtime tag is unavailable (HTTP ${tag_status})" >&2
  exit 1
}
[ "$(registry_digest)" = "${image_digest}" ] || {
  echo "immutable runtime tag does not resolve to the attested digest" >&2
  exit 1
}

run_cosign() {
  local password="$1"
  shift
  local password_arguments=()
  if [ -n "${password}" ]; then
    password_arguments=(-e COSIGN_PASSWORD)
  fi
  COSIGN_PASSWORD="${password}" docker run --rm \
    --cap-drop ALL \
    --cpus 1 \
    --memory 512m \
    --memory-swap 512m \
    --pids-limit 128 \
    --read-only \
    --security-opt no-new-privileges \
    --tmpfs /tmp:rw,noexec,nosuid,size=32m \
    --user "$(id -u):$(id -g)" \
    "${password_arguments[@]}" \
    -e COSIGN_DOCKER_MEDIA_TYPES=1 \
    -e DOCKER_CONFIG=/docker \
    -v "${docker_config}:/docker:ro" \
    -v "${input_directory}:/input:ro" \
    -v "${secret_directory}:/run/secret:ro" \
    "${cosign_image}" "$@"
}

docker pull "${cosign_image}" >/dev/null
if ! run_cosign "${cosign_password}" \
  public-key \
  --key /run/secret/cosign.key >"${derived_public_key}"; then
  echo "Cosign private key could not produce a public key" >&2
  exit 1
fi
cmp --silent "${derived_public_key}" "${input_directory}/cosign.pub" || {
  echo "Cosign private key does not match the committed trust root" >&2
  exit 1
}

attachment_status="$(head_manifest "${attachment_tag}")"
case "${attachment_status}" in
  404)
    if ! run_cosign "${cosign_password}" \
      attest -y \
      --key /run/secret/cosign.key \
      --type openvex \
      --predicate /input/openvex.json \
      --use-signing-config=false \
      --tlog-upload=false \
      --new-bundle-format=false \
      "${image}" >"${signing_log}" 2>&1; then
      tail -n 120 "${signing_log}" >&2
      echo "OpenVEX attestation publication failed" >&2
      exit 1
    fi
    attachment_status="$(head_manifest "${attachment_tag}")"
    [ "${attachment_status}" = 200 ] || {
      echo "published attestation is unavailable (HTTP ${attachment_status})" >&2
      exit 1
    }
    ;;
  200) ;;
  *)
    echo "attestation manifest check failed closed with HTTP ${attachment_status}" >&2
    exit 1
    ;;
esac
unset cosign_password
attachment_digest="$(registry_digest)"
[[ "${attachment_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "attestation manifest digest is invalid" >&2
  exit 1
}

if ! run_cosign "" \
  verify-attestation \
  --key /input/cosign.pub \
  --type openvex \
  --insecure-ignore-tlog \
  "${image}" >"${verification}"; then
  echo "OpenVEX attestation signature verification failed" >&2
  exit 1
fi
python3 "$(dirname "$0")/validate_attestation.py" \
  --verification "${verification}" \
  --predicate "${input_directory}/openvex.json" \
  --image "${image}" >/dev/null
post_verify_status="$(head_manifest "${attachment_tag}")"
[ "${post_verify_status}" = 200 ] || {
  echo "attestation disappeared during verification" >&2
  exit 1
}
[ "$(registry_digest)" = "${attachment_digest}" ] || {
  echo "attestation manifest changed during verification" >&2
  exit 1
}

printf '%s@%s\n' \
  "${image_repository}:${attachment_tag}" \
  "${attachment_digest}"
