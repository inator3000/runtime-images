#!/usr/bin/env bash
set -euo pipefail

source_image="${1:?source image or staged digest is required}"
repository="${2:?registry repository is required}"
tag="${3:?discovery tag is required}"
ci_kit_root="${4:?ci-kit root is required}"
mode="${5:-publish}"
expected_revision="${6:?expected source revision is required}"
expected_version="${7:?expected image version is required}"
expected_kind="${8:?expected runtime kind is required}"
expected_target="${9:?expected Docker target is required}"
expected_version_arg="${10:?expected version build argument is required}"
expected_material_digests="${11:?expected base material digests are required}"
expected_runner_evidence_digest="${12:?expected runner evidence digest is required}"
expected_release_evidence_digest="${13:?expected release authority evidence digest is required}"
expected_release_evidence_uri="${14:?expected release authority evidence URI is required}"

case "${repository}" in
  *[!a-z0-9./_-]*|*..*|*//*|*/|'')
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
[[ "${expected_revision}" =~ ^[0-9a-f]{40}$ ]] || {
  echo "expected source revision is invalid" >&2
  exit 1
}
[[ "${expected_kind}" =~ ^[a-z0-9-]+$ ]] || {
  echo "expected runtime kind is invalid" >&2
  exit 1
}
[[ "${expected_target}" =~ ^[A-Za-z0-9_-]+$ ]] || {
  echo "expected Docker target is invalid" >&2
  exit 1
}
[[ "${expected_version_arg}" =~ ^[A-Z][A-Z0-9_]+$ ]] || {
  echo "expected version build argument is invalid" >&2
  exit 1
}
IFS=, read -r -a material_digests <<< "${expected_material_digests}"
[ "${#material_digests[@]}" -gt 0 ] || {
  echo "expected base material digests are required" >&2
  exit 1
}
for material_digest in "${material_digests[@]}"; do
  [[ "${material_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "expected base material digest is invalid" >&2
    exit 1
  }
done
[[ "${expected_runner_evidence_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "expected runner evidence digest is invalid" >&2
  exit 1
}
[[ "${expected_release_evidence_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "expected release authority evidence digest is invalid" >&2
  exit 1
}
[[ "${expected_release_evidence_uri}" =~ ^https://gitea\.misaka\.ai/api/packages/inator3000/generic/release-evidence/[A-Za-z0-9][A-Za-z0-9._+-]{0,255}/release-evidence\.json$ ]] || {
  echo "expected release authority evidence URI is invalid" >&2
  exit 1
}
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
[ -f "$(dirname "$0")/verify_remote_image_evidence.py" ] || {
  echo "remote image evidence verifier is unavailable" >&2
  exit 1
}
[ -f "$(dirname "$0")/verify_release_reference.py" ] || {
  echo "exact release reference verifier is unavailable" >&2
  exit 1
}
case "${mode}" in
  preflight|stage|promote|publish) ;;
  *)
    echo "publication mode must be preflight, stage, promote, or publish" >&2
    exit 1
    ;;
esac

registry="${repository%%/*}"
registry_path="${repository#*/}"
accept_header='application/vnd.oci.image.index.v1+json'
temporary_directory="$(mktemp -d)"
docker_config="${temporary_directory}/docker"
netrc="${temporary_directory}/netrc"
local_stage_image=""
cleanup() {
  if [ -n "${local_stage_image}" ]; then
    docker_safe image rm "${local_stage_image}" >/dev/null 2>&1 || true
  fi
  rm -rf -- "${temporary_directory}"
}
trap cleanup EXIT INT TERM
mkdir -m 700 -- "${docker_config}"
umask 077
printf 'machine %s\nlogin %s\npassword %s\n' \
  "${registry}" "${REGISTRY_USER}" "${REGISTRY_PASSWORD}" > "${netrc}"

docker_safe() {
  DOCKER_CONFIG="${docker_config}" \
  DOCKER_CONTEXT=default \
  DOCKER_HOST=unix:///var/run/docker.sock \
  BUILDX_BUILDER= \
    docker "$@"
}

registry_get() {
  local reference="${1:?manifest reference is required}"
  local prefix="${2:?output prefix is required}"
  local accept="${3:-${accept_header}}"
  curl --silent --show-error \
    --max-filesize $((16 * 1024 * 1024)) \
    --output "${prefix}.body" \
    --dump-header "${prefix}.headers" \
    --write-out '%{http_code}' \
    --netrc-file "${netrc}" \
    --header "Accept: ${accept}" \
    "https://${registry}/v2/${registry_path}/manifests/${reference}" \
    > "${prefix}.status"
}

manifest_digest() {
  local prefix="${1:?manifest prefix is required}"
  local expected_media_type="${2:-application/vnd.oci.image.index.v1+json}"
  local digest
  digest="$(
    python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
      --headers "${prefix}.headers"
  )"
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "registry returned an invalid manifest digest" >&2
    exit 1
  }
  python3 - \
    "${prefix}.headers" "${prefix}.body" "${digest}" \
    "${expected_media_type}" <<'PY'
import hashlib
from pathlib import Path
import sys

headers = Path(sys.argv[1]).read_text(encoding="iso-8859-1")
body = Path(sys.argv[2]).read_bytes()
expected = sys.argv[3]
expected_media_type = sys.argv[4]
content_types = []
for line in headers.splitlines():
    name, separator, value = line.partition(":")
    if separator and name.strip().lower() == "content-type":
        content_types.append(value.strip().split(";", maxsplit=1)[0].lower())
if not content_types or content_types[-1] != expected_media_type:
    raise SystemExit("registry manifest media type is invalid")
if not 1 <= len(body) <= 16 * 1024 * 1024:
    raise SystemExit("registry manifest size is invalid")
actual = "sha256:" + hashlib.sha256(body).hexdigest()
if actual != expected:
    raise SystemExit("registry manifest body does not match its digest")
PY
  printf '%s\n' "${digest}"
}

registry_blob_get() {
  local digest="${1:?blob digest is required}"
  local output="${2:?blob output is required}"
  local status
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "registry blob digest is invalid" >&2
    exit 1
  }
  status="$(
    curl --silent --show-error \
      --max-filesize $((64 * 1024 * 1024)) \
      --output "${output}" \
      --write-out '%{http_code}' \
      --netrc-file "${netrc}" \
      "https://${registry}/v2/${registry_path}/blobs/${digest}"
  )"
  [ "${status}" = 200 ] || {
    echo "registry blob fetch failed closed with HTTP ${status}" >&2
    exit 1
  }
  [ "$(sha256sum "${output}" | awk '{ print "sha256:" $1 }')" = "${digest}" ] || {
    echo "registry blob does not match its digest" >&2
    exit 1
  }
}

registry_put() {
  local manifest_body="${1:?manifest body is required}"
  local prefix="${2:?output prefix is required}"
  curl --silent --show-error \
    --request PUT \
    --output "${prefix}.body" \
    --dump-header "${prefix}.headers" \
    --write-out '%{http_code}' \
    --netrc-file "${netrc}" \
    --header 'Content-Type: application/vnd.oci.image.index.v1+json' \
    --data-binary "@${manifest_body}" \
    "https://${registry}/v2/${registry_path}/manifests/${tag}" \
    > "${prefix}.status"
}

verify_remote() {
  local reference="${1:?digest reference is required}"
  local output="${2:?evidence receipt is required}"
  local runner_evidence_mode="${3:-exact}"
  local evidence_root
  evidence_root="$(mktemp -d "${temporary_directory}/evidence.XXXXXX")"
  local root_digest="${reference#*@}"
  local runnable_digest
  local attestation_digest
  local config_digest
  local attestation_config_digest
  local -a material_arguments=()
  local -a runner_evidence_arguments=()
  local -a release_evidence_arguments=()
  [[ "${root_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "remote evidence reference digest is invalid" >&2
    exit 1
  }
  registry_get \
    "${root_digest}" "${evidence_root}/root" \
    application/vnd.oci.image.index.v1+json
  [ "$(< "${evidence_root}/root.status")" = 200 ] || {
    echo "remote OCI root is unavailable" >&2
    exit 1
  }
  [ "$(manifest_digest "${evidence_root}/root")" = "${root_digest}" ] || {
    echo "remote OCI root digest changed" >&2
    exit 1
  }
  read -r runnable_digest attestation_digest < <(
    python3 - "${evidence_root}/root.body" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    root = json.load(source)
manifests = root.get("manifests") if isinstance(root, dict) else None
if not isinstance(manifests, list):
    raise SystemExit("remote OCI descriptor set is invalid")
runnable = []
attestation = []
for item in manifests:
    if not isinstance(item, dict):
        raise SystemExit("remote OCI descriptor is invalid")
    annotations = item.get("annotations", {})
    if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
        attestation.append(item.get("digest"))
    else:
        runnable.append(item.get("digest"))
if len(runnable) != 1 or len(attestation) != 1:
    raise SystemExit("remote OCI image/attestation set is ambiguous")
if any(not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value)
       for value in runnable + attestation):
    raise SystemExit("remote OCI child digest is invalid")
print(runnable[0], attestation[0])
PY
  )
  registry_get \
    "${runnable_digest}" "${evidence_root}/runnable" \
    application/vnd.oci.image.manifest.v1+json
  [ "$(< "${evidence_root}/runnable.status")" = 200 ] || {
    echo "remote runnable manifest is unavailable" >&2
    exit 1
  }
  [ "$(manifest_digest "${evidence_root}/runnable" application/vnd.oci.image.manifest.v1+json)" = "${runnable_digest}" ] || {
    echo "remote runnable manifest digest changed" >&2
    exit 1
  }
  registry_get \
    "${attestation_digest}" "${evidence_root}/attestation" \
    application/vnd.oci.image.manifest.v1+json
  [ "$(< "${evidence_root}/attestation.status")" = 200 ] || {
    echo "remote attestation manifest is unavailable" >&2
    exit 1
  }
  [ "$(manifest_digest "${evidence_root}/attestation" application/vnd.oci.image.manifest.v1+json)" = "${attestation_digest}" ] || {
    echo "remote attestation manifest digest changed" >&2
    exit 1
  }
  config_digest="$(
    python3 - "${evidence_root}/runnable.body" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    manifest = json.load(source)
config = manifest.get("config") if isinstance(manifest, dict) else None
digest = config.get("digest") if isinstance(config, dict) else None
if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
    raise SystemExit("remote image config digest is invalid")
print(digest)
PY
  )"
  registry_blob_get "${config_digest}" "${evidence_root}/config.json"
  attestation_config_digest="$(
    python3 - "${evidence_root}/attestation.body" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    manifest = json.load(source)
config = manifest.get("config") if isinstance(manifest, dict) else None
digest = config.get("digest") if isinstance(config, dict) else None
if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
    raise SystemExit("remote attestation config digest is invalid")
print(digest)
PY
  )"
  registry_blob_get \
    "${attestation_config_digest}" \
    "${evidence_root}/attestation-config.json"
  mkdir -m 700 "${evidence_root}/statements"
  while IFS= read -r statement_digest; do
    registry_blob_get \
      "${statement_digest}" \
      "${evidence_root}/statements/${statement_digest#sha256:}.json"
  done < <(
    python3 - "${evidence_root}/attestation.body" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    manifest = json.load(source)
layers = manifest.get("layers") if isinstance(manifest, dict) else None
if not isinstance(layers, list) or len(layers) != 2:
    raise SystemExit("remote attestation layer set is invalid")
for layer in layers:
    digest = layer.get("digest") if isinstance(layer, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise SystemExit("remote attestation layer digest is invalid")
    print(digest)
PY
  )
  for material_digest in "${material_digests[@]}"; do
    material_arguments+=(--material-digest "${material_digest}")
  done
  case "${runner_evidence_mode}" in
    exact)
      runner_evidence_arguments=(
        --runner-evidence-digest "${expected_runner_evidence_digest}"
      )
      release_evidence_arguments=(
        --release-evidence-digest "${expected_release_evidence_digest}"
        --release-evidence-uri "${expected_release_evidence_uri}"
      )
      ;;
    *) echo "remote evidence mode is invalid" >&2; exit 1 ;;
  esac
  python3 "$(dirname "$0")/verify_remote_image_evidence.py" \
    --root "${evidence_root}/root.body" \
    --runnable "${evidence_root}/runnable.body" \
    --config "${evidence_root}/config.json" \
    --attestation "${evidence_root}/attestation.body" \
    --attestation-config "${evidence_root}/attestation-config.json" \
    --statements "${evidence_root}/statements" \
    --reference "${reference}" \
    --repository "${repository}" \
    --tag "${tag}" \
    --revision "${expected_revision}" \
    --version "${expected_version}" \
    --kind "${expected_kind}" \
    --target "${expected_target}" \
    --version-arg "${expected_version_arg}" \
    "${material_arguments[@]}" \
    "${runner_evidence_arguments[@]}" \
    "${release_evidence_arguments[@]}" \
    --output "${output}"
  rm -rf -- "${evidence_root}"
}

if ! printf '%s' "${REGISTRY_PASSWORD}" \
  | docker_safe login \
      --username "${REGISTRY_USER}" \
      --password-stdin \
      "${registry}" >/dev/null; then
  echo "registry login failed" >&2
  exit 1
fi

if [ "${mode}" = preflight ]; then
  registry_get "${tag}" "${temporary_directory}/final"
  case "$(< "${temporary_directory}/final.status")" in
    404) exit 0 ;;
    200)
      manifest_digest "${temporary_directory}/final" >/dev/null
      exit 0
      ;;
    *)
      echo "registry manifest preflight failed closed with HTTP $(< "${temporary_directory}/final.status")" >&2
      exit 1
      ;;
  esac
fi

if [ "${mode}" = stage ]; then
  source_id="$(docker_safe image inspect --format '{{.Id}}' "${source_image}")"
  [[ "${source_id}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "source image ID is invalid" >&2
    exit 1
  }
  staging_nonce="$(python3 - <<'PY'
import secrets

print(secrets.token_hex(20))
PY
)"
  [[ "${staging_nonce}" =~ ^[0-9a-f]{40}$ ]] || {
    echo "could not generate a safe registry staging tag" >&2
    exit 1
  }
  staging_tag="runtime-stage-${staging_nonce}"
  local_stage_image="${repository}:${staging_tag}"
  docker_safe tag "${source_image}" "${local_stage_image}"
  [ "$(docker_safe image inspect --format '{{.Id}}' "${local_stage_image}")" = "${source_id}" ] || {
    echo "staged local tag does not retain the source image identity" >&2
    exit 1
  }
  push_output="${temporary_directory}/push.log"
  if ! docker_safe push "${local_stage_image}" > "${push_output}" 2>&1; then
    tail -n 120 "${push_output}" >&2
    echo "registry staging push failed" >&2
    exit 1
  fi
  push_digest="$(
    python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
      --push-output "${push_output}"
  )"
  registry_get "${staging_tag}" "${temporary_directory}/stage"
  [ "$(< "${temporary_directory}/stage.status")" = 200 ] || {
    echo "staged image is unavailable" >&2
    exit 1
  }
  stage_digest="$(manifest_digest "${temporary_directory}/stage")"
  [ "${stage_digest}" = "${push_digest}" ] || {
    echo "registry staging digest changed after push" >&2
    exit 1
  }
  stage_ref="${repository}@${stage_digest}"
  verify_remote "${stage_ref}" "${temporary_directory}/stage-receipt.json"
  python3 "$(dirname "$0")/verify_release_reference.py" \
    --repository "${repository}" "${stage_ref}"
  exit 0
fi

if [ "${mode}" = publish ]; then
  stage_ref="$(
    "$0" "${source_image}" "${repository}" "${tag}" "${ci_kit_root}" \
      stage "${expected_revision}" "${expected_version}" "${expected_kind}" \
      "${expected_target}" "${expected_version_arg}" \
      "${expected_material_digests}" "${expected_runner_evidence_digest}" \
      "${expected_release_evidence_digest}" "${expected_release_evidence_uri}"
  )"
  "$0" "${stage_ref}" "${repository}" "${tag}" "${ci_kit_root}" \
    promote "${expected_revision}" "${expected_version}" "${expected_kind}" \
    "${expected_target}" "${expected_version_arg}" \
    "${expected_material_digests}" "${expected_runner_evidence_digest}" \
    "${expected_release_evidence_digest}" "${expected_release_evidence_uri}"
  exit 0
fi

case "${source_image}" in
  "${repository}"@sha256:[0-9a-f][0-9a-f]*) ;;
  *)
    echo "promotion source must be a digest in the target repository" >&2
    exit 1
    ;;
esac
stage_digest="${source_image#*@}"
[[ "${stage_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "promotion source digest is invalid" >&2
  exit 1
}
registry_get "${stage_digest}" "${temporary_directory}/stage"
[ "$(< "${temporary_directory}/stage.status")" = 200 ] || {
  echo "staged image manifest is unavailable" >&2
  exit 1
}
fetched_stage_digest="$(manifest_digest "${temporary_directory}/stage")"
[ "${fetched_stage_digest}" = "${stage_digest}" ] || {
  echo "staged image digest changed during promotion" >&2
  exit 1
}
verify_remote "${source_image}" "${temporary_directory}/stage-receipt.json"

registry_get "${tag}" "${temporary_directory}/final"
case "$(< "${temporary_directory}/final.status")" in
  404)
    registry_put \
      "${temporary_directory}/stage.body" \
      "${temporary_directory}/put"
    [ "$(< "${temporary_directory}/put.status")" = 201 ] || {
      echo "discovery manifest PUT failed with HTTP $(< "${temporary_directory}/put.status")" >&2
      exit 1
    }
    put_digest="$(
      python3 "${ci_kit_root}/scripts/registry_manifest_digest.py" \
        --headers "${temporary_directory}/put.headers"
    )"
    [ "${put_digest}" = "${stage_digest}" ] || {
      echo "discovery manifest PUT changed the digest" >&2
      exit 1
    }
    registry_get "${tag}" "${temporary_directory}/published"
    [ "$(< "${temporary_directory}/published.status")" = 200 ] || {
      echo "fresh discovery image is unavailable" >&2
      exit 1
    }
    published_digest="$(manifest_digest "${temporary_directory}/published")"
    [ "${published_digest}" = "${stage_digest}" ] || {
      echo "fresh discovery tag does not resolve to the exact staged digest" >&2
      exit 1
    }
    ;;
  200)
    # Existing tags are discovery metadata only. Validate the registry response,
    # but never select its digest as the released identity for this attempt.
    manifest_digest "${temporary_directory}/final" >/dev/null
    ;;
  *)
    echo "registry manifest promotion failed closed with HTTP $(< "${temporary_directory}/final.status")" >&2
    exit 1
    ;;
esac

published_ref="${repository}@${stage_digest}"
python3 "$(dirname "$0")/verify_release_reference.py" \
  --repository "${repository}" "${published_ref}"
