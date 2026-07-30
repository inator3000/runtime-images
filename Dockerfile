# syntax=docker/dockerfile:1

ARG PYTHON_IMAGE=python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6

FROM ${PYTHON_IMAGE} AS patched-python

ARG IMAGE_REVISION

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random

LABEL org.opencontainers.image.source="https://gitea.misaka.ai/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.python.version="3.14.6" \
      ai.misaka.inator.python.upstream="python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6" \
      ai.misaka.inator.python.security-backports="CVE-2026-15308,CVE-2026-11940,CVE-2026-11972"

COPY patches/apply_cpython_html_parser_patch.py \
     patches/apply_cpython_tarfile_patches.py \
     /tmp/runtime-image-patches/

RUN set -eu; \
    test -n "${IMAGE_REVISION}"; \
    test -r /etc/ssl/certs/ca-certificates.crt; \
    python /tmp/runtime-image-patches/apply_cpython_html_parser_patch.py; \
    python /tmp/runtime-image-patches/apply_cpython_tarfile_patches.py; \
    rm -rf /tmp/runtime-image-patches; \
    rm -f /usr/local/lib/python3.14/html/__pycache__/parser*.pyc; \
    rm -f /usr/local/lib/python3.14/__pycache__/tarfile*.pyc; \
    python -c "from html.parser import HTMLParser; import inspect, tarfile; parser = HTMLParser(); assert hasattr(parser, '_pending'); seek = inspect.getsource(tarfile._Stream.seek); links = inspect.getsource(tarfile.TarFile.makelink_with_filter); assert 'if not data:' in seek; assert 'unfiltered.replace(name=tarinfo.name, deep=False)' in links"

FROM patched-python AS runtime

ARG IMAGE_REVISION
ARG RUNTIME_VERSION=3.14.6-r1

LABEL org.opencontainers.image.title="inator3000 Python runtime" \
      org.opencontainers.image.description="Hardened shared Python runtime for inator3000 applications" \
      org.opencontainers.image.version="${RUNTIME_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-runtime"

RUN set -eu; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip-*.dist-info; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14; \
    find /usr/local/lib/python3.14 -type d -name __pycache__ -prune -exec rm -rf '{}' +; \
    if python -m pip --version >/dev/null 2>&1; then \
      echo "pip must not be present in the runtime image" >&2; \
      exit 1; \
    fi; \
    addgroup --system --gid 10001 app; \
    adduser --system --uid 10001 --ingroup app --no-create-home app

USER 10001:10001

FROM patched-python AS builder

ARG IMAGE_REVISION
ARG BUILDER_VERSION=3.14.6-uv0.11.32-r1
ARG UV_VERSION=0.11.32

LABEL org.opencontainers.image.title="inator3000 Python builder" \
      org.opencontainers.image.description="Pinned Python and uv builder for inator3000 applications" \
      org.opencontainers.image.version="${BUILDER_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-builder" \
      ai.misaka.inator.uv.version="${UV_VERSION}"

RUN set -eu; \
    python -m pip install --disable-pip-version-check --no-cache-dir "uv==${UV_VERSION}"; \
    python -c "import importlib.metadata as metadata; assert metadata.version('uv') == '${UV_VERSION}'"; \
    uv --version
