#!/usr/bin/env bash
set -euo pipefail

image="${1:?signer image is required}"
expected_revision="${2:?image revision is required}"
expected_manifest_sha256="$(sha256sum versions.json | awk '{print $1}')"

eval "$(python3 scripts/manifest.py shell)"

label() {
  docker image inspect --format "{{ index .Config.Labels \"$2\" }}" "$1"
}

test "$(label "${image}" org.opencontainers.image.version)" = "${SIGNER_VERSION}"
test "$(label "${image}" org.opencontainers.image.revision)" = "${expected_revision}"
test "$(label "${image}" ai.misaka.inator.runtime.kind)" = signer-runtime
test "$(label "${image}" ai.misaka.inator.signer.agent-kit.version)" = \
  "${SIGNER_AGENT_KIT_VERSION}"
test "$(label "${image}" ai.misaka.inator.signer.agent-kit.revision)" = \
  "${SIGNER_AGENT_KIT_REVISION}"
test "$(label "${image}" ai.misaka.inator.signer.agent-kit.sha256)" = \
  "${SIGNER_AGENT_KIT_SHA256}"
test "$(label "${image}" ai.misaka.inator.signer.cryptography.version)" = \
  "${SIGNER_CRYPTOGRAPHY_VERSION}"
test "$(label "${image}" ai.misaka.inator.signer.cryptography.sha256)" = \
  "${SIGNER_CRYPTOGRAPHY_SHA256}"
test "$(docker image inspect --format '{{.Config.User}}' "${image}")" = 10002:10002

docker run --rm "${image}" self-test
test "$(
  docker run --rm --entrypoint sha256sum "${image}" \
    /usr/share/inator3000/signer-runtime/versions.json | awk '{print $1}'
)" = "${expected_manifest_sha256}"
docker run --rm --entrypoint python "${image}" -c \
  "import importlib.metadata as m; assert m.version('inator-agent-kit') == '${SIGNER_AGENT_KIT_VERSION}'; assert m.version('cryptography') == '${SIGNER_CRYPTOGRAPHY_VERSION}'"
docker run --rm --entrypoint sh "${image}" -ec '
  test "$(id -u)" = 10002
  test "$(id -g)" = 10002
  test ! -e /var/cache/ldconfig/aux-cache
  ! command -v pip
  ! command -v pip3
  ! command -v uv
  ! command -v node
  ! command -v npm
  ! command -v openssl
  ! python -m pip --version
'
