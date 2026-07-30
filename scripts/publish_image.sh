#!/usr/bin/env bash
set -euo pipefail

source_image="${1:?source image is required}"
repository="${2:?registry repository is required}"
tag="${3:?immutable tag is required}"
ci_kit_root="${4:?ci-kit root is required}"
mode="${5:-publish}"

case "${repository}" in
  *[!a-z0-9./:_-]*|*..*|*//*|*/|'')
    echo "registry repository is invalid" >&2
    exit 1
    ;;
esac
case "${tag}" in
  *[!A-Za-z0-9._-]*|'')
    echo "registry tag is invalid" >&2
    exit 1
    ;;
esac
case "${REGISTRY_USER:-}${REGISTRY_PASSWORD:-}" in
  *$'\n'*|*$'\r'*)
    echo "registry credentials contain an unsupported newline" >&2
    exit 1
    ;;
esac
[ -n "${REGISTRY_USER:-}" ] && [ -n "${REGISTRY_PASSWORD:-}" ] || {
  echo "registry credentials are required" >&2
  exit 1
}
[ -f "${ci_kit_root}/scripts/registry_manifest_digest.py" ] || {
  echo "pinned ci-kit digest parser is unavailable" >&2
  exit 1
}
case "${mode}" in
  preflight|publish) ;;
  *) echo "publication mode must be preflight or publish" >&2; exit 1 ;;
esac

registry="${repository%%/*}"
registry_path="${repository#*/}"
remote_image="${repository}:${tag}"
accept_header='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'
temporary_directory="$(mktemp -d)"
docker_config="${temporary_directory}/docker"
netrc="${temporary_directory}/netrc"
headers="${temporary_directory}/headers"
push_output="${temporary_directory}/push.log"
digest_image=""
cleanup() {
  local image_refs=("${remote_image}")
  if [ -n "${digest_image}" ]; then
    image_refs+=("${digest_image}")
  fi
  docker image rm "${image_refs[@]}" >/dev/null 2>&1 || true
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT INT TERM
mkdir -m 700 -- "${docker_config}"
umask 077
printf 'machine %s\nlogin %s\npassword %s\n' \
  "${registry}" "${REGISTRY_USER}" "${REGISTRY_PASSWORD}" > "${netrc}"

source_id="$(docker image inspect --format '{{.Id}}' "${source_image}")"
[[ "${source_id}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "source image ID is invalid" >&2
  exit 1
}

if ! printf '%s' "${REGISTRY_PASSWORD}" \
  | DOCKER_CONFIG="${docker_config}" docker login \
      --username "${REGISTRY_USER}" \
      --password-stdin \
      "${registry}" >/dev/null; then
  echo "registry login failed" >&2
  exit 1
fi

status="$(
  curl --silent --show-error --output /dev/null \
    --dump-header "${headers}" --write-out '%{http_code}' --head \
    --netrc-file "${netrc}" --header "Accept: ${accept_header}" \
    "https://${registry}/v2/${registry_path}/manifests/${tag}"
)"
case "${status}" in
  200)
    registry_digest="$(
      python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
        --headers "${headers}"
    )"
    ;;
  404)
    if [ "${mode}" = preflight ]; then
      exit 0
    fi
    docker tag "${source_id}" "${remote_image}"
    if ! DOCKER_CONFIG="${docker_config}" \
      docker push "${remote_image}" >"${push_output}" 2>&1; then
      tail -n 120 "${push_output}" >&2
      echo "registry push failed" >&2
      exit 1
    fi
    push_digest="$(
      python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
        --push-output "${push_output}"
    )"

    : >"${headers}"
    status="$(
      curl --silent --show-error --output /dev/null \
        --dump-header "${headers}" --write-out '%{http_code}' --head \
        --netrc-file "${netrc}" --header "Accept: ${accept_header}" \
        "https://${registry}/v2/${registry_path}/manifests/${tag}"
    )"
    [ "${status}" = 200 ] || {
      echo "published image is unavailable (HTTP ${status})" >&2
      exit 1
    }
    registry_digest="$(
      python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
        --headers "${headers}"
    )"
    [ "${registry_digest}" = "${push_digest}" ] || {
      echo "registry digest changed after push" >&2
      exit 1
    }
    ;;
  *)
    echo "registry manifest check failed closed with HTTP ${status}" >&2
    exit 1
    ;;
esac

digest_image="${repository}@${registry_digest}"
DOCKER_CONFIG="${docker_config}" docker pull "${digest_image}" >/dev/null
digest_id="$(docker image inspect --format '{{.Id}}' "${digest_image}")"
[ "${digest_id}" = "${source_id}" ] || {
  echo "published digest does not match the tested local image" >&2
  exit 1
}
[ "${mode}" = publish ] || exit 0
printf '%s\n' "${digest_image}"
