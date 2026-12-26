#!/usr/bin/env bash
set -euo pipefail

node_runtime_image="${1:?Node runtime image is required}"
node_builder_image="${2:?Node builder image is required}"
python_node_runtime_image="${3:?Python + Node runtime image is required}"
expected_revision="${4:?image revision is required}"

case "${expected_revision}" in
  *[!0-9a-f]*|'') echo "revision must be a lowercase commit SHA" >&2; exit 1 ;;
esac
[ "${#expected_revision}" -eq 40 ] || {
  echo "revision must be a full commit SHA" >&2
  exit 1
}

eval "$(python3 scripts/manifest.py shell)"

label() {
  docker image inspect \
    --format "{{ index .Config.Labels \"$2\" }}" \
    "$1"
}

assert_common_node_labels() {
  local image="$1"
  [ "$(label "${image}" org.opencontainers.image.revision)" = \
    "${expected_revision}" ]
  [ "$(label "${image}" ai.misaka.inator.node.version)" = \
    "${NODE_VERSION}" ]
  [ "$(label "${image}" ai.misaka.inator.node.upstream-npm.version)" = \
    "${NODE_UPSTREAM_NPM_VERSION}" ]
  [ "$(label "${image}" ai.misaka.inator.node.ca-bundle.sha256)" = \
    "${NODE_CA_BUNDLE_SHA256}" ]
}

assert_common_node_labels "${node_runtime_image}"
assert_common_node_labels "${node_builder_image}"
assert_common_node_labels "${python_node_runtime_image}"

for image in "${node_runtime_image}" "${node_builder_image}"; do
  [ "$(label "${image}" ai.misaka.inator.debian.security-upgrades)" = \
    "${NODE_DEBIAN_SECURITY_UPGRADES}" ]
  docker run --rm --entrypoint sh "${image}" -ec '
    version_format="$1"
    shift
    for spec in "$@"; do
      test "$(dpkg-query -W -f="${version_format}" "${spec%%=*}")" = "${spec#*=}"
    done
  ' sh '${Version}' ${NODE_DEBIAN_SECURITY_UPGRADES//,/ }
done

[ "$(label "${node_runtime_image}" org.opencontainers.image.version)" = \
  "${NODE_RUNTIME_VERSION}" ]
[ "$(label "${node_runtime_image}" ai.misaka.inator.runtime.kind)" = \
  "node-runtime" ]
[ "$(label "${node_runtime_image}" ai.misaka.inator.node.openssl.version)" = \
  "${NODE_OPENSSL_VERSION}" ]
[ "$(label "${node_runtime_image}" ai.misaka.inator.security.evidence.sha256)" = \
  "${NODE_SECURITY_EVIDENCE_SHA256}" ]
[ "$(label "${node_builder_image}" org.opencontainers.image.version)" = \
  "${NODE_BUILDER_VERSION}" ]
[ "$(label "${node_builder_image}" ai.misaka.inator.runtime.kind)" = \
  "node-builder" ]
[ "$(label "${node_builder_image}" ai.misaka.inator.npm.version)" = \
  "${NPM_VERSION}" ]
[ "$(label "${node_builder_image}" ai.misaka.inator.npm.sha256)" = \
  "${NPM_SHA256}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.tar.version)" = \
  "${NPM_OVERRIDE_TAR_VERSION}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.tar.sha256)" = \
  "${NPM_OVERRIDE_TAR_SHA256}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.ip-address.version)" = \
  "${NPM_OVERRIDE_IP_ADDRESS_VERSION}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.ip-address.sha256)" = \
  "${NPM_OVERRIDE_IP_ADDRESS_SHA256}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.brace-expansion.version)" = \
  "${NPM_OVERRIDE_BRACE_EXPANSION_VERSION}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.brace-expansion.sha256)" = \
  "${NPM_OVERRIDE_BRACE_EXPANSION_SHA256}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.undici.version)" = \
  "${NPM_OVERRIDE_UNDICI_VERSION}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.undici.sha256)" = \
  "${NPM_OVERRIDE_UNDICI_SHA256}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.http-cache-semantics.version)" = \
  "${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION}" ]
[ "$(label "${node_builder_image}" \
  ai.misaka.inator.npm.override.http-cache-semantics.sha256)" = \
  "${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256}" ]
[ "$(label "${node_builder_image}" ai.misaka.inator.node.openssl.version)" = \
  "${NODE_OPENSSL_VERSION}" ]
[ "$(label "${node_builder_image}" ai.misaka.inator.security.evidence.sha256)" = \
  "${NODE_SECURITY_EVIDENCE_SHA256}" ]
[ "$(docker image inspect --format '{{.Config.User}}' \
  "${node_builder_image}")" = "root" ]
[ "$(label "${python_node_runtime_image}" org.opencontainers.image.version)" = \
  "${PYTHON_NODE_RUNTIME_VERSION}" ]
[ "$(label "${python_node_runtime_image}" ai.misaka.inator.runtime.kind)" = \
  "python-node-runtime" ]
[ "$(label "${python_node_runtime_image}" \
  ai.misaka.inator.node.openssl.version)" = "${NODE_OPENSSL_VERSION}" ]
[ "$(label "${python_node_runtime_image}" \
  ai.misaka.inator.security.node-evidence.sha256)" = \
  "${NODE_SECURITY_EVIDENCE_SHA256}" ]
[ "$(label "${python_node_runtime_image}" \
  ai.misaka.inator.openssl.debian-version)" = "${OPENSSL_DEBIAN_VERSION}" ]
[ "$(label "${python_node_runtime_image}" \
  ai.misaka.inator.debian.security-upgrades)" = "${DEBIAN_SECURITY_UPGRADES}" ]
[ "$(label "${python_node_runtime_image}" \
  ai.misaka.inator.node.debian-packages)" = "${PYTHON_NODE_DEBIAN_PACKAGES}" ]
docker run --rm --entrypoint sh "${python_node_runtime_image}" -ec '
  version_format="$1"
  shift
  for spec in "$@"; do
    test "$(dpkg-query -W -f="${version_format}" "${spec%%=*}")" = "${spec#*=}"
  done
' sh '${Version}' \
  "libssl3t64=${OPENSSL_DEBIAN_VERSION}" \
  "openssl=${OPENSSL_DEBIAN_VERSION}" \
  "openssl-provider-legacy=${OPENSSL_DEBIAN_VERSION}" \
  ${DEBIAN_SECURITY_UPGRADES//,/ } \
  ${PYTHON_NODE_DEBIAN_PACKAGES//,/ }

for image in "${node_runtime_image}" "${python_node_runtime_image}"; do
  [ "$(docker image inspect --format '{{.Config.User}}' "${image}")" = \
    "10001:10001" ]
  docker run --rm --entrypoint sh "${image}" -ec '
    expected_node="$1"
    expected_openssl="$2"
    expected_evidence="$3"
    expected_ca_bundle="$4"
    test "$(node --version)" = "v${expected_node}"
    test "$(node -p '\''process.versions.openssl'\'')" = "${expected_openssl}"
    test "$(id -u)" = 10001
    test "$(id -g)" = 10001
    test "$({ sha256sum /usr/share/inator3000/security/node-evidence.json; } | awk '\''{ print $1 }'\'')" = "${expected_evidence}"
    test "$({ sha256sum /etc/ssl/certs/ca-certificates.crt; } | awk '\''{ print $1 }'\'')" = "${expected_ca_bundle}"
    ! command -v corepack
    ! command -v npm
    ! command -v npx
    ! command -v yarn
    ! command -v yarnpkg
  ' sh "${NODE_VERSION}" "${NODE_OPENSSL_VERSION}" \
    "${NODE_SECURITY_EVIDENCE_SHA256}" "${NODE_CA_BUNDLE_SHA256}"
done

docker run --rm \
  --mount \
  "type=bind,source=${PWD}/scripts/verify_npm_toolchain.mjs,target=/tmp/verify_npm_toolchain.mjs,readonly" \
  --entrypoint sh "${node_builder_image}" -ec '
  expected_node="$1"
  expected_upstream_npm="$2"
  expected_npm="$3"
  expected_tar="$4"
  expected_ip_address="$5"
  expected_brace_expansion="$6"
  expected_sigstore="$7"
  expected_picomatch="$8"
  expected_openssl="$9"
  expected_evidence="${10}"
  expected_ca_bundle="${11}"
  expected_undici="${12}"
  expected_http_cache_semantics="${13}"
  test "$(node --version)" = "v${expected_node}"
  test "${expected_upstream_npm}" != "${expected_npm}"
  test "$(npm --version)" = "${expected_npm}"
  node /tmp/verify_npm_toolchain.mjs \
    /usr/local/lib/node_modules/npm \
    "npm=${expected_npm}" \
    "tar=${expected_tar}" \
    "ip-address=${expected_ip_address}" \
    "sigstore=${expected_sigstore}" \
    "brace-expansion=${expected_brace_expansion}" \
    "undici=${expected_undici}" \
    "http-cache-semantics=${expected_http_cache_semantics}" \
    "picomatch=${expected_picomatch}"
  test "$(node -p '\''process.versions.openssl'\'')" = "${expected_openssl}"
  test -r /etc/ssl/certs/ca-certificates.crt
  test "$({ sha256sum /usr/share/inator3000/security/node-evidence.json; } | awk '\''{ print $1 }'\'')" = "${expected_evidence}"
  test "$({ sha256sum /etc/ssl/certs/ca-certificates.crt; } | awk '\''{ print $1 }'\'')" = "${expected_ca_bundle}"
' sh "${NODE_VERSION}" "${NODE_UPSTREAM_NPM_VERSION}" "${NPM_VERSION}" \
  "${NPM_OVERRIDE_TAR_VERSION}" "${NPM_OVERRIDE_IP_ADDRESS_VERSION}" \
  "${NPM_OVERRIDE_BRACE_EXPANSION_VERSION}" \
  "${NPM_BUNDLED_SIGSTORE_VERSION}" \
  "${NPM_BUNDLED_PICOMATCH_VERSION}" "${NODE_OPENSSL_VERSION}" \
  "${NODE_SECURITY_EVIDENCE_SHA256}" "${NODE_CA_BUNDLE_SHA256}" \
  "${NPM_OVERRIDE_UNDICI_VERSION}" \
  "${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION}"

docker run --rm --entrypoint sh "${python_node_runtime_image}" -ec '
  test "$(python --version)" = "Python $1"
  ! command -v pip
  ! command -v uv
  ! command -v cc
  ! command -v gcc
' sh "${PYTHON_VERSION}"

docker run --rm -i --read-only --tmpfs /tmp --entrypoint python \
  "${python_node_runtime_image}" -I -S - < scripts/verify_stdlib_bytecode.py
