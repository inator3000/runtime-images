# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

ARG PYTHON_IMAGE=python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6

FROM ${PYTHON_IMAGE} AS patched-python

ARG IMAGE_REVISION
ARG OPENSSL_DEBIAN_VERSION=3.5.7-1~deb13u2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random

LABEL org.opencontainers.image.source="https://gitea.misaka.ai/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.python.version="3.14.6" \
      ai.misaka.inator.python.upstream="python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6" \
      ai.misaka.inator.python.security-backports="CVE-2026-15308,CVE-2026-11940,CVE-2026-11972" \
      ai.misaka.inator.openssl.debian-version="${OPENSSL_DEBIAN_VERSION}"

COPY patches/apply_cpython_html_parser_patch.py \
     patches/apply_cpython_tarfile_patches.py \
     /tmp/runtime-image-patches/
COPY security/evidence.json security/openvex.json /usr/share/inator3000/security/

RUN set -eu; \
    test -n "${IMAGE_REVISION}"; \
    test -n "${OPENSSL_DEBIAN_VERSION}"; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      --only-upgrade \
      --no-install-recommends \
      "libssl3t64=${OPENSSL_DEBIAN_VERSION}" \
      "openssl=${OPENSSL_DEBIAN_VERSION}" \
      "openssl-provider-legacy=${OPENSSL_DEBIAN_VERSION}"; \
    for package in libssl3t64 openssl openssl-provider-legacy; do \
      test "$(dpkg-query -W -f='${Version}' "${package}")" = \
        "${OPENSSL_DEBIAN_VERSION}"; \
    done; \
    rm -rf /var/lib/apt/lists/*; \
    test -r /etc/ssl/certs/ca-certificates.crt; \
    python /tmp/runtime-image-patches/apply_cpython_html_parser_patch.py; \
    python /tmp/runtime-image-patches/apply_cpython_tarfile_patches.py; \
    rm -rf /tmp/runtime-image-patches; \
    chmod 0444 /usr/share/inator3000/security/evidence.json; \
    chmod 0444 /usr/share/inator3000/security/openvex.json; \
    rm -f /usr/local/lib/python3.14/html/__pycache__/parser*.pyc; \
    rm -f /usr/local/lib/python3.14/__pycache__/tarfile*.pyc; \
    python -c "from html.parser import HTMLParser; import inspect, tarfile; parser = HTMLParser(); assert hasattr(parser, '_pending'); seek = inspect.getsource(tarfile._Stream.seek); links = inspect.getsource(tarfile.TarFile.makelink_with_filter); assert 'if not data:' in seek; assert 'unfiltered.replace(name=tarinfo.name, deep=False)' in links"

FROM patched-python AS runtime

ARG IMAGE_REVISION
ARG RUNTIME_VERSION=3.14.6-r2
ARG SECURITY_EVIDENCE_SHA256

LABEL org.opencontainers.image.title="inator3000 Python runtime" \
      org.opencontainers.image.description="Hardened shared Python runtime for inator3000 applications" \
      org.opencontainers.image.version="${RUNTIME_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-runtime" \
      ai.misaka.inator.security.evidence.sha256="${SECURITY_EVIDENCE_SHA256}"

RUN set -eu; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip-*.dist-info; \
    rm -rf /usr/local/lib/python3.14/ensurepip; \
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
ARG BUILDER_VERSION=3.14.6-uv0.11.32-r2
ARG UV_VERSION=0.11.32
ARG UV_SHA256
ARG SECURITY_EVIDENCE_SHA256

LABEL org.opencontainers.image.title="inator3000 Python builder" \
      org.opencontainers.image.description="Pinned Python and uv builder for inator3000 applications" \
      org.opencontainers.image.version="${BUILDER_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-builder" \
      ai.misaka.inator.uv.version="${UV_VERSION}" \
      ai.misaka.inator.uv.sha256="${UV_SHA256}" \
      ai.misaka.inator.security.evidence.sha256="${SECURITY_EVIDENCE_SHA256}"

RUN set -eu; \
    test -n "${UV_SHA256}"; \
    printf 'uv==%s --hash=sha256:%s\n' "${UV_VERSION}" "${UV_SHA256}" \
      > /tmp/uv-requirements.txt; \
    python -m pip install \
      --disable-pip-version-check \
      --no-cache-dir \
      --no-deps \
      --only-binary=:all: \
      --require-hashes \
      --requirement /tmp/uv-requirements.txt; \
    rm -f /tmp/uv-requirements.txt; \
    python -c "import importlib.metadata as metadata; assert metadata.version('uv') == '${UV_VERSION}'"; \
    uv --version
