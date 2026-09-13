#!/usr/bin/env bash
set -euo pipefail

runtime_image="${1:?runtime image is required}"
builder_image="${2:?builder image is required}"
expected_revision="${3:?image revision is required}"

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

[ "$(label "${runtime_image}" org.opencontainers.image.version)" = "${RUNTIME_VERSION}" ]
[ "$(label "${runtime_image}" org.opencontainers.image.revision)" = "${expected_revision}" ]
[ "$(label "${runtime_image}" ai.misaka.inator.runtime.kind)" = "python-runtime" ]
[ "$(label "${runtime_image}" ai.misaka.inator.openssl.debian-version)" = "${OPENSSL_DEBIAN_VERSION}" ]
[ "$(label "${builder_image}" org.opencontainers.image.version)" = "${BUILDER_VERSION}" ]
[ "$(label "${builder_image}" org.opencontainers.image.revision)" = "${expected_revision}" ]
[ "$(label "${builder_image}" ai.misaka.inator.runtime.kind)" = "python-builder" ]
[ "$(label "${builder_image}" ai.misaka.inator.openssl.debian-version)" = "${OPENSSL_DEBIAN_VERSION}" ]
[ "$(label "${builder_image}" ai.misaka.inator.uv.version)" = "${UV_VERSION}" ]
[ "$(label "${builder_image}" ai.misaka.inator.uv.sha256)" = "${UV_SHA256}" ]
[ "$(label "${runtime_image}" ai.misaka.inator.security.evidence.sha256)" = "${SECURITY_EVIDENCE_SHA256}" ]
[ "$(label "${builder_image}" ai.misaka.inator.security.evidence.sha256)" = "${SECURITY_EVIDENCE_SHA256}" ]
[ "$(label "${runtime_image}" ai.misaka.inator.debian.security-upgrades)" = "${DEBIAN_SECURITY_UPGRADES}" ]
[ "$(label "${builder_image}" ai.misaka.inator.debian.security-upgrades)" = "${DEBIAN_SECURITY_UPGRADES}" ]
[ "$(docker image inspect --format '{{.Config.User}}' "${runtime_image}")" = "10001:10001" ]

for image in "${runtime_image}" "${builder_image}"; do
  docker run --rm --entrypoint sh "${image}" -ec '
    expected="$1"
    version_format="$2"
    for package in libssl3t64 openssl openssl-provider-legacy; do
      test "$(dpkg-query -W -f="${version_format}" "${package}")" = "${expected}"
    done
  ' sh "${OPENSSL_DEBIAN_VERSION}" '${Version}'
  docker run --rm --entrypoint sh "${image}" -ec '
    version_format="$1"
    shift
    for spec in "$@"; do
      test "$(dpkg-query -W -f="${version_format}" "${spec%%=*}")" = "${spec#*=}"
    done
  ' sh '${Version}' ${DEBIAN_SECURITY_UPGRADES//,/ }
  docker run --rm "${image}" python -c \
    "from html.parser import HTMLParser; import hashlib, inspect, pathlib, tarfile; assert hasattr(HTMLParser(), '_pending'); assert 'if not data:' in inspect.getsource(tarfile._Stream.seek); assert 'unfiltered.replace(name=tarinfo.name, deep=False)' in inspect.getsource(tarfile.TarFile.makelink_with_filter); assert hashlib.sha256(pathlib.Path('/usr/local/lib/python3.14/html/parser.py').read_bytes()).hexdigest() == '951b46301862483dbcb3debbbd39b4cef3b85ebe488f86cc2ff667f834dfe523'; assert hashlib.sha256(pathlib.Path('/usr/local/lib/python3.14/tarfile.py').read_bytes()).hexdigest() == 'cd40ce00679141627abfea49e2b9fa8245b6af1cdf1e29cb0e45559d08090635'; assert hashlib.sha256(pathlib.Path('/usr/share/inator3000/security/evidence.json').read_bytes()).hexdigest() == '${SECURITY_EVIDENCE_SHA256}'"
done

docker run --rm --entrypoint sh "${runtime_image}" -ec '
  test "$(python --version)" = "Python 3.14.6"
  ! command -v uv
  ! command -v pip
  ! command -v pip3
  ! command -v cc
  ! command -v gcc
  ! command -v make
  ! python -m pip --version
  ! python -m ensurepip --version
  test "$(id -u)" = 10001
  test "$(id -g)" = 10001
'

docker run --rm --entrypoint sh "${builder_image}" -ec \
  "test \"\$(python --version)\" = \"Python ${PYTHON_VERSION}\"; python -c \"import importlib.metadata as metadata; assert metadata.version('uv') == '${UV_VERSION}'\"; uv --version"
