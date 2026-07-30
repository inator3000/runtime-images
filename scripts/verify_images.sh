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
[ "$(label "${builder_image}" org.opencontainers.image.version)" = "${BUILDER_VERSION}" ]
[ "$(label "${builder_image}" org.opencontainers.image.revision)" = "${expected_revision}" ]
[ "$(label "${builder_image}" ai.misaka.inator.runtime.kind)" = "python-builder" ]
[ "$(label "${builder_image}" ai.misaka.inator.uv.version)" = "${UV_VERSION}" ]
[ "$(docker image inspect --format '{{.Config.User}}' "${runtime_image}")" = "10001:10001" ]

docker run --rm "${runtime_image}" python -c \
  "from html.parser import HTMLParser; import inspect, tarfile; assert hasattr(HTMLParser(), '_pending'); assert 'if not data:' in inspect.getsource(tarfile._Stream.seek); assert 'unfiltered.replace(name=tarinfo.name, deep=False)' in inspect.getsource(tarfile.TarFile.makelink_with_filter)"

docker run --rm --entrypoint sh "${runtime_image}" -ec '
  test "$(python --version)" = "Python 3.14.6"
  ! command -v uv
  ! command -v pip
  ! command -v pip3
  ! command -v cc
  ! command -v gcc
  ! command -v make
  ! python -m pip --version
  test "$(id -u)" = 10001
  test "$(id -g)" = 10001
'

docker run --rm --entrypoint sh "${builder_image}" -ec \
  "test \"\$(python --version)\" = \"Python ${PYTHON_VERSION}\"; python -c \"import importlib.metadata as metadata; assert metadata.version('uv') == '${UV_VERSION}'\"; uv --version"
