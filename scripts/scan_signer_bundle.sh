#!/usr/bin/env bash
set -euo pipefail

bundle_directory="${1:?bundle directory is required}"
image_archive_name="${2:?image archive filename is required}"
sbom_name="${3:?SBOM filename is required}"
output_name="${4:?scan output filename is required}"
syft_image="${5:?exact Syft image is required}"
grype_image="${6:?exact Grype image is required}"
database_url="${7:?exact Grype database URL is required}"
database_sha256="${8:?exact Grype database digest is required}"
database_built="${9:?exact Grype database build time is required}"
database_schema="${10:?exact Grype database schema is required}"
source_revision="${11:?exact source revision is required}"
signer_version="${12:?exact signer version is required}"
signer_tool_image="${SIGNER_TOOL_IMAGE:?exact signer tool image ID is required}"
signer_source_root="${SIGNER_SOURCE_ROOT:?signer source root is required}"

safe_filename() {
  case "${1}" in
    ""|*[!A-Za-z0-9._+-]*|*..*)
      echo "signer bundle evidence filename is invalid: ${1}" >&2
      exit 1
      ;;
  esac
}
safe_filename "${image_archive_name}"
safe_filename "${sbom_name}"
safe_filename "${output_name}"
[[ "${syft_image}" =~ ^anchore/syft:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]] || {
  echo "Syft image must be the exact versioned official digest" >&2
  exit 1
}
[[ "${grype_image}" =~ ^anchore/grype:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]] || {
  echo "Grype image must be the exact versioned official digest" >&2
  exit 1
}
[[ "${database_url}" =~ ^https://grype\.anchore\.io/databases/v6/[A-Za-z0-9._:+-]+\.tar\.zst$ ]] || {
  echo "Grype database URL must pin an official v6 archive" >&2
  exit 1
}
[[ "${database_sha256}" =~ ^[0-9a-f]{64}$ ]] || {
  echo "Grype database digest must be an exact SHA-256" >&2
  exit 1
}
[[ "${database_built}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z$ ]] || {
  echo "Grype database build time is invalid" >&2
  exit 1
}
[[ "${database_schema}" =~ ^v6\.[0-9]+\.[0-9]+$ ]] || {
  echo "Grype database schema is invalid" >&2
  exit 1
}
[[ "${source_revision}" =~ ^[0-9a-f]{40}$ ]] || {
  echo "signer source revision must be a full commit SHA" >&2
  exit 1
}
[[ "${signer_version}" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || {
  echo "signer version is invalid" >&2
  exit 1
}
[[ "${signer_tool_image}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "signer tool image must be an exact local image ID" >&2
  exit 1
}
[ -d "${signer_source_root}" ] && [ ! -L "${signer_source_root}" ] || {
  echo "signer source root is unsafe" >&2
  exit 1
}
signer_source_root="$(realpath -e -- "${signer_source_root}")"
[ -d "${bundle_directory}" ] && [ ! -L "${bundle_directory}" ] || {
  echo "signer bundle directory is unsafe" >&2
  exit 1
}
bundle_directory="$(realpath -e -- "${bundle_directory}")"
image_archive="${bundle_directory}/${image_archive_name}"
sbom="${bundle_directory}/${sbom_name}"
output="${bundle_directory}/${output_name}"
fixture="${signer_source_root}/tests/fixtures/fixable-critical.spdx.json"
openvex="${signer_source_root}/security/openvex.json"
security_evidence="${signer_source_root}/security/evidence.json"
[ -f "${image_archive}" ] && [ ! -L "${image_archive}" ] || {
  echo "signer image archive is unsafe" >&2
  exit 1
}
[ "$(stat -c '%s' -- "${image_archive}")" -le $((1024 * 1024 * 1024)) ] || {
  echo "signer image archive exceeds 1 GiB" >&2
  exit 1
}
[ -f "${fixture}" ] && [ ! -L "${fixture}" ] || {
  echo "fixable vulnerability integration fixture is unsafe" >&2
  exit 1
}
# OpenVEX exists only while the runtime carries backports. The exact release
# revision decides; the checkout must agree with it either way.
if git -C "${signer_source_root}" cat-file -e \
    "${source_revision}:security/openvex.json" 2>/dev/null; then
  has_openvex=true
  [ -f "${openvex}" ] && [ ! -L "${openvex}" ] || {
    echo "tracked OpenVEX document is unsafe" >&2
    exit 1
  }
else
  has_openvex=false
  [ ! -e "${openvex}" ] && [ ! -L "${openvex}" ] || {
    echo "OpenVEX document is not part of the exact release revision" >&2
    exit 1
  }
fi
[ -f "${security_evidence}" ] && [ ! -L "${security_evidence}" ] || {
  echo "tracked security evidence is unsafe" >&2
  exit 1
}
[ ! -e "${sbom}" ] && [ ! -L "${sbom}" ] || {
  echo "refusing to overwrite signer bundle SBOM" >&2
  exit 1
}
[ ! -e "${output}" ] && [ ! -L "${output}" ] || {
  echo "refusing to overwrite signer bundle scan evidence" >&2
  exit 1
}

sbom_partial="${sbom}.partial"
output_partial="${output}.partial"
scan_root="$(mktemp -d "${RUNNER_TEMP:-/tmp}/signer-scan.XXXXXX")"
cleanup() {
  rm -f -- "${sbom_partial}" "${output_partial}"
  case "${scan_root}" in
    "${RUNNER_TEMP:-/tmp}"/signer-scan.*) rm -rf -- "${scan_root}" ;;
    *) echo "refusing to remove unexpected signer scan directory" >&2 ;;
  esac
}
trap cleanup EXIT INT TERM

database_archive="${scan_root}/database.tar.zst"
database_cache="${scan_root}/cache"
raw_sbom="${scan_root}/raw-spdx.json"
raw_scan="${scan_root}/raw-grype.json"
fixture_scan="${scan_root}/fixture-grype.json"
vex_snapshot="${scan_root}/openvex.json"
evidence_snapshot="${scan_root}/security-evidence.json"
mkdir -m 700 -- "${database_cache}"

vex_scan_arguments=()
vex_canonical_arguments=()
if [ "${has_openvex}" = true ]; then
  git -C "${signer_source_root}" cat-file blob \
    "${source_revision}:security/openvex.json" > "${vex_snapshot}"
  chmod 444 -- "${vex_snapshot}"
  [ "$(stat -c '%s' -- "${vex_snapshot}")" -le $((1024 * 1024)) ] || {
    echo "tracked OpenVEX exceeds 1 MiB" >&2
    exit 1
  }
  cmp --silent "${openvex}" "${vex_snapshot}" || {
    echo "tracked OpenVEX differs from the exact release revision" >&2
    exit 1
  }
  vex_scan_arguments=(--vex /scan/openvex.json)
  vex_canonical_arguments=(--vex /scan/openvex.json)
fi
git -C "${signer_source_root}" cat-file blob \
  "${source_revision}:security/evidence.json" > "${evidence_snapshot}"
chmod 444 -- "${evidence_snapshot}"
[ "$(stat -c '%s' -- "${evidence_snapshot}")" -le $((1024 * 1024)) ] || {
  echo "tracked security evidence exceeds 1 MiB" >&2
  exit 1
}
cmp --silent "${security_evidence}" "${evidence_snapshot}" || {
  echo "tracked security evidence differs from the exact release revision" >&2
  exit 1
}

docker pull "${syft_image}" >/dev/null
docker pull "${grype_image}" >/dev/null
docker run --rm \
  --cap-drop ALL \
  --cpus 2 \
  --memory 2g \
  --memory-swap 2g \
  --pids-limit 256 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e SYFT_CHECK_FOR_APP_UPDATE=false \
  -v "${bundle_directory}:/evidence:ro" \
  "${syft_image}" \
  "docker-archive:/evidence/${image_archive_name}" \
  --output spdx-json > "${raw_sbom}"
docker run --rm \
  --cap-drop ALL \
  --cpus 1 \
  --memory 512m \
  --memory-swap 512m \
  --pids-limit 64 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --user "$(id -u):$(id -g)" \
  --entrypoint /usr/local/bin/python3 \
  -v "${signer_source_root}:/source:ro" \
  -v "${bundle_directory}:/evidence:rw" \
  -v "${scan_root}:/scan:ro" \
  "${signer_tool_image}" \
  /source/scripts/signer_bundle.py canonicalize-sbom \
  --raw /scan/raw-spdx.json \
  --output "/evidence/${sbom_name}.partial" \
  --source-revision "${source_revision}" \
  --signer-version "${signer_version}" \
  --syft-image "${syft_image}"
mv -- "${sbom_partial}" "${sbom}"

curl --fail --location --proto '=https' --tlsv1.2 \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 300 \
  --output "${database_archive}" "${database_url}"
printf '%s  %s\n' "${database_sha256}" "${database_archive}" | sha256sum -c -
docker run --rm \
  --cap-drop ALL \
  --cpus 2 \
  --memory 2g \
  --memory-swap 2g \
  --pids-limit 256 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --user "$(id -u):$(id -g)" \
  -e GRYPE_DB_CACHE_DIR=/grype-cache \
  -e GRYPE_DB_AUTO_UPDATE=false \
  -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  -e GRYPE_DB_VALIDATE_AGE=false \
  -v "${database_archive}:/database.tar.zst:ro" \
  -v "${database_cache}:/grype-cache:rw" \
  "${grype_image}" db import /database.tar.zst >/dev/null

docker run --rm \
  --cap-drop ALL \
  --cpus 2 \
  --memory 2g \
  --memory-swap 2g \
  --pids-limit 256 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --user "$(id -u):$(id -g)" \
  -e GRYPE_DB_CACHE_DIR=/grype-cache \
  -e GRYPE_DB_AUTO_UPDATE=false \
  -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  -e GRYPE_DB_VALIDATE_AGE=false \
  -v "${database_cache}:/grype-cache:ro" \
  -v "${signer_source_root}/tests/fixtures:/fixtures:ro" \
  "${grype_image}" \
  sbom:/fixtures/fixable-critical.spdx.json \
  --only-fixed \
  --output json > "${fixture_scan}"
docker run --rm \
  --cap-drop ALL \
  --cpus 1 \
  --memory 512m \
  --memory-swap 512m \
  --pids-limit 64 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --user "$(id -u):$(id -g)" \
  --entrypoint /usr/local/bin/python3 \
  -v "${signer_source_root}:/source:ro" \
  -v "${scan_root}:/scan:ro" \
  "${signer_tool_image}" \
  /source/scripts/signer_bundle.py validate-fixable-fixture \
  --raw /scan/fixture-grype.json

docker run --rm \
  --cap-drop ALL \
  --cpus 2 \
  --memory 2g \
  --memory-swap 2g \
  --pids-limit 256 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --user "$(id -u):$(id -g)" \
  -e GRYPE_DB_CACHE_DIR=/grype-cache \
  -e GRYPE_DB_AUTO_UPDATE=false \
  -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  -e GRYPE_DB_VALIDATE_AGE=false \
  -v "${database_cache}:/grype-cache:ro" \
  -v "${bundle_directory}:/evidence:ro" \
  -v "${scan_root}:/scan:ro" \
  "${grype_image}" \
  "sbom:/evidence/${sbom_name}" \
  "${vex_scan_arguments[@]}" \
  --output json > "${raw_scan}"
docker run --rm \
  --cap-drop ALL \
  --cpus 1 \
  --memory 512m \
  --memory-swap 512m \
  --pids-limit 64 \
  --read-only \
  --security-opt no-new-privileges \
  --network none \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --user "$(id -u):$(id -g)" \
  --entrypoint /usr/local/bin/python3 \
  -v "${signer_source_root}:/source:ro" \
  -v "${bundle_directory}:/evidence:rw" \
  -v "${scan_root}:/scan:ro" \
  "${signer_tool_image}" \
  /source/scripts/signer_bundle.py canonicalize-scan \
  --raw /scan/raw-grype.json \
  --output "/evidence/${output_name}.partial" \
  --sbom "/evidence/${sbom_name}" \
  --scanner-image "${grype_image}" \
  --database-url "${database_url}" \
  --database-sha256 "${database_sha256}" \
  --database-built "${database_built}" \
  --database-schema "${database_schema}" \
  "${vex_canonical_arguments[@]}" \
  --security-evidence /scan/security-evidence.json \
  --source-revision "${source_revision}"
mv -- "${output_partial}" "${output}"
chmod 444 -- "${sbom}" "${output}"
rm -rf -- "${scan_root}"
trap - EXIT INT TERM
