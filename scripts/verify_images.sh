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
[ "$(label "${builder_image}" ai.misaka.inator.builder.debian-packages)" = "${BUILDER_DEBIAN_PACKAGES}" ]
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
    "import hashlib, pathlib; assert hashlib.sha256(pathlib.Path('/usr/share/inator3000/security/evidence.json').read_bytes()).hexdigest() == '${SECURITY_EVIDENCE_SHA256}'"
  # OpenSSL runs without the FIPS provider: hashlib's FIPS enforcement path
  # (CVE-2026-119170 on 3.14.10) is not reachable here.
  docker run --rm "${image}" python -c \
    "import _hashlib, hashlib; assert _hashlib.get_fips_mode() == 0; hashlib.md5(b'')"
done

docker run --rm --entrypoint sh "${runtime_image}" -ec '
  test "$(python --version)" = "Python $1"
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
' sh "${PYTHON_VERSION}"

docker run --rm --entrypoint sh "${builder_image}" -ec \
  "test \"\$(python --version)\" = \"Python ${PYTHON_VERSION}\"; python -c \"import importlib.metadata as metadata; assert metadata.version('uv') == '${UV_VERSION}'\"; uv --version"

# The builder compiles C extensions for dependencies without a wheel for this
# CPython: its pinned toolchain must build and load one end to end.
docker run --rm --entrypoint sh "${builder_image}" -ec '
  version_format="$1"
  shift
  for spec in "$@"; do
    test "$(dpkg-query -W -f="${version_format}" "${spec%%=*}")" = "${spec#*=}"
  done
  probe="$(mktemp -d)"
  printf "%s\n" \
    "#include <Python.h>" \
    "static struct PyModuleDef probe = {PyModuleDef_HEAD_INIT, \"probe\", NULL, -1, NULL};" \
    "PyMODINIT_FUNC PyInit_probe(void) { return PyModule_Create(&probe); }" \
    > "${probe}/probe.c"
  gcc -shared -fPIC $(python3-config --includes) "${probe}/probe.c" \
    -o "${probe}/probe$(python3-config --extension-suffix)"
  PYTHONPATH="${probe}" python -c "import probe"
  rm -rf "${probe}"
' sh '${Version}' ${BUILDER_DEBIAN_PACKAGES//,/ }

docker run --rm -i --read-only --tmpfs /tmp --entrypoint python \
  "${runtime_image}" -I -S - < scripts/verify_stdlib_bytecode.py
