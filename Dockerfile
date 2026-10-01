# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

ARG PYTHON_IMAGE=python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6
ARG NODE_IMAGE=node:22.23.2-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5

FROM ${PYTHON_IMAGE} AS python-base

FROM python-base AS patched-python

ARG IMAGE_REVISION
ARG OPENSSL_DEBIAN_VERSION=3.5.7-1~deb13u3
# Exact Debian security builds installed over the upstream slim image, as
# "package=version" pairs; the manifest is the source of truth.
ARG DEBIAN_SECURITY_UPGRADES=perl-base=5.40.1-6+deb13u1,libc6=2.41-12+deb13u4,libc-bin=2.41-12+deb13u4,libsqlite3-0=3.46.1-7+deb13u2,gzip=1.13-1+deb13u1,libpcre2-8-0=10.46-1~deb13u3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random

LABEL org.opencontainers.image.source="https://gitea.misaka.ai/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.python.version="3.14.6" \
      ai.misaka.inator.python.upstream="python:3.14.6-slim@sha256:cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6" \
      ai.misaka.inator.python.security-backports="CVE-2026-15308,CVE-2026-11940,CVE-2026-11972" \
      ai.misaka.inator.openssl.debian-version="${OPENSSL_DEBIAN_VERSION}" \
      ai.misaka.inator.debian.security-upgrades="${DEBIAN_SECURITY_UPGRADES}"

COPY patches/apply_cpython_html_parser_patch.py \
     patches/apply_cpython_tarfile_patches.py \
     /tmp/runtime-image-patches/
COPY security/evidence.json security/openvex.json /usr/share/inator3000/security/

RUN set -eu; \
    test -n "${IMAGE_REVISION}"; \
    test -n "${OPENSSL_DEBIAN_VERSION}"; \
    test -n "${DEBIAN_SECURITY_UPGRADES}"; \
    security_upgrades="$(printf '%s' "${DEBIAN_SECURITY_UPGRADES}" | tr ',' ' ')"; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      --only-upgrade \
      --no-install-recommends \
      "libssl3t64=${OPENSSL_DEBIAN_VERSION}" \
      "openssl=${OPENSSL_DEBIAN_VERSION}" \
      "openssl-provider-legacy=${OPENSSL_DEBIAN_VERSION}" \
      ${security_upgrades}; \
    for package in libssl3t64 openssl openssl-provider-legacy; do \
      test "$(dpkg-query -W -f='${Version}' "${package}")" = \
        "${OPENSSL_DEBIAN_VERSION}"; \
    done; \
    for spec in ${security_upgrades}; do \
      test "$(dpkg-query -W -f='${Version}' "${spec%%=*}")" = "${spec#*=}"; \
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
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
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
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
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

FROM patched-python AS signer-runtime

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG SIGNER_VERSION
ARG SIGNER_AGENT_KIT_VERSION
ARG SIGNER_AGENT_KIT_REVISION
ARG SIGNER_AGENT_KIT_SHA256
ARG SIGNER_CRYPTOGRAPHY_VERSION
ARG SIGNER_CRYPTOGRAPHY_SHA256
ARG SIGNER_CFFI_VERSION
ARG SIGNER_CFFI_SHA256
ARG SIGNER_PYCPARSER_VERSION
ARG SIGNER_PYCPARSER_SHA256

USER root

COPY --link=true --from=signer_wheels / /tmp/signer-wheelhouse/
COPY --link=true versions.json /usr/share/inator3000/signer-runtime/versions.json

LABEL org.opencontainers.image.title="inator3000 hermetic signer runtime" \
      org.opencontainers.image.description="Policy-bound Ed25519 agent release signer" \
      org.opencontainers.image.version="${SIGNER_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="signer-runtime" \
      ai.misaka.inator.signer.agent-kit.version="${SIGNER_AGENT_KIT_VERSION}" \
      ai.misaka.inator.signer.agent-kit.revision="${SIGNER_AGENT_KIT_REVISION}" \
      ai.misaka.inator.signer.agent-kit.sha256="${SIGNER_AGENT_KIT_SHA256}" \
      ai.misaka.inator.signer.cryptography.version="${SIGNER_CRYPTOGRAPHY_VERSION}" \
      ai.misaka.inator.signer.cryptography.sha256="${SIGNER_CRYPTOGRAPHY_SHA256}" \
      ai.misaka.inator.signer.cffi.version="${SIGNER_CFFI_VERSION}" \
      ai.misaka.inator.signer.cffi.sha256="${SIGNER_CFFI_SHA256}" \
      ai.misaka.inator.signer.pycparser.version="${SIGNER_PYCPARSER_VERSION}" \
      ai.misaka.inator.signer.pycparser.sha256="${SIGNER_PYCPARSER_SHA256}"

RUN set -eu; \
    test -n "${IMAGE_REVISION}"; \
    test "$(sha256sum /tmp/signer-wheelhouse/inator_agent_kit-*.whl | awk '{print $1}')" = \
      "${SIGNER_AGENT_KIT_SHA256}"; \
    test "$(sha256sum /tmp/signer-wheelhouse/cryptography-*.whl | awk '{print $1}')" = \
      "${SIGNER_CRYPTOGRAPHY_SHA256}"; \
    test "$(sha256sum /tmp/signer-wheelhouse/cffi-*.whl | awk '{print $1}')" = \
      "${SIGNER_CFFI_SHA256}"; \
    test "$(sha256sum /tmp/signer-wheelhouse/pycparser-*.whl | awk '{print $1}')" = \
      "${SIGNER_PYCPARSER_SHA256}"; \
    python -m pip install \
      --disable-pip-version-check \
      --no-cache-dir \
      --no-deps \
      --no-index \
      /tmp/signer-wheelhouse/*.whl; \
    python -c "import importlib.metadata as m; assert m.version('inator-agent-kit') == '${SIGNER_AGENT_KIT_VERSION}'; assert m.version('cryptography') == '${SIGNER_CRYPTOGRAPHY_VERSION}'; assert m.version('cffi') == '${SIGNER_CFFI_VERSION}'; assert m.version('pycparser') == '${SIGNER_PYCPARSER_VERSION}'"; \
    inator-signer self-test; \
    rm -rf /tmp/signer-wheelhouse; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip-*.dist-info; \
    rm -rf /usr/local/lib/python3.14/ensurepip; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14; \
    rm -f /usr/bin/openssl; \
    chmod 0444 /usr/share/inator3000/signer-runtime/versions.json; \
    find /usr/local/lib/python3.14 -type d -name __pycache__ -prune -exec rm -rf '{}' +; \
    addgroup --system --gid 10002 signer; \
    adduser --system --uid 10002 --ingroup signer --no-create-home signer; \
    rm -f /var/cache/ldconfig/aux-cache; \
    ! python -m pip --version

USER 10002:10002

ENTRYPOINT ["/usr/local/bin/inator-signer"]
CMD ["self-test"]

FROM ${NODE_IMAGE} AS node-base

ARG IMAGE_REVISION
ARG NODE_VERSION=22.23.2
ARG NODE_UPSTREAM_NPM_VERSION=10.9.8
ARG NODE_OPENSSL_VERSION=3.5.7
ARG NODE_CA_BUNDLE_SHA256
ARG NODE_SECURITY_EVIDENCE_SHA256
# Exact Debian 12 security builds installed over the upstream Node slim image.
ARG NODE_DEBIAN_SECURITY_UPGRADES=libpcre2-8-0=10.42-1+deb12u1

LABEL org.opencontainers.image.source="https://gitea.misaka.ai/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.node.version="${NODE_VERSION}" \
      ai.misaka.inator.node.upstream="node:22.23.2-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5" \
      ai.misaka.inator.node.upstream-npm.version="${NODE_UPSTREAM_NPM_VERSION}" \
      ai.misaka.inator.node.openssl.version="${NODE_OPENSSL_VERSION}" \
      ai.misaka.inator.node.ca-bundle.sha256="${NODE_CA_BUNDLE_SHA256}" \
      ai.misaka.inator.security.evidence.sha256="${NODE_SECURITY_EVIDENCE_SHA256}" \
      ai.misaka.inator.debian.security-upgrades="${NODE_DEBIAN_SECURITY_UPGRADES}"

COPY --link=true --from=python-base \
     /etc/ssl/certs/ca-certificates.crt \
     /etc/ssl/certs/ca-certificates.crt
COPY security/node-evidence.json /usr/share/inator3000/security/node-evidence.json

RUN set -eu; \
    test -n "${IMAGE_REVISION}"; \
    test -n "${NODE_CA_BUNDLE_SHA256}"; \
    test -n "${NODE_SECURITY_EVIDENCE_SHA256}"; \
    test -n "${NODE_DEBIAN_SECURITY_UPGRADES}"; \
    security_upgrades="$(printf '%s' "${NODE_DEBIAN_SECURITY_UPGRADES}" | tr ',' ' ')"; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      --only-upgrade \
      --no-install-recommends \
      ${security_upgrades}; \
    for spec in ${security_upgrades}; do \
      test "$(dpkg-query -W -f='${Version}' "${spec%%=*}")" = "${spec#*=}"; \
    done; \
    rm -rf /var/lib/apt/lists/*; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    test "$(npm --version)" = "${NODE_UPSTREAM_NPM_VERSION}"; \
    test "$(node -p 'process.versions.openssl')" = "${NODE_OPENSSL_VERSION}"; \
    test -r /etc/ssl/certs/ca-certificates.crt; \
    test "$(sha256sum /etc/ssl/certs/ca-certificates.crt | awk '{ print $1 }')" = \
      "${NODE_CA_BUNDLE_SHA256}"; \
    chmod 0444 /usr/share/inator3000/security/node-evidence.json

FROM node-base AS node-builder

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG NODE_BUILDER_VERSION=22.23.2-npm12.0.2-r1
ARG NODE_VERSION=22.23.2
ARG NODE_UPSTREAM_NPM_VERSION=10.9.8
ARG NPM_VERSION=12.0.2
ARG NPM_SHA256=5dbb86c71d07a1957f2e90734092dd6a58bdcd9ebc2d8d41ca1c6e6a21d364e1
ARG NPM_OVERRIDE_TAR_VERSION=7.5.21
ARG NPM_OVERRIDE_TAR_SHA256=bcedf25a21daecd1a18fb5e19ab855b7d79ec8ef1da175e8ba85cfc0ed0069d1
ARG NPM_OVERRIDE_IP_ADDRESS_VERSION=10.3.1
ARG NPM_OVERRIDE_IP_ADDRESS_SHA256=ad1790063beea11a312c801df30d58e147de762f4f77787552376eb7424623e5
ARG NPM_OVERRIDE_BRACE_EXPANSION_VERSION=5.0.12
ARG NPM_OVERRIDE_BRACE_EXPANSION_SHA256=ef8448ec78f20b692f04fa6d01f39b5ab34c66404bea3429f5a39c6c9e0be8b4
ARG NPM_OVERRIDE_UNDICI_VERSION=6.28.1
ARG NPM_OVERRIDE_UNDICI_SHA256=e18191aac9c0ff43dac7fe9b10b7041a22d07addb7b66a6e8ac14a52a5b69b74
ARG NPM_BUNDLED_SIGSTORE_VERSION=5.0.0
ARG NPM_BUNDLED_PICOMATCH_VERSION=4.0.5

USER root

LABEL org.opencontainers.image.title="inator3000 Node builder" \
      org.opencontainers.image.description="Digest-pinned Node and patched npm builder for inator3000 frontends" \
      org.opencontainers.image.version="${NODE_BUILDER_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="node-builder" \
      ai.misaka.inator.node.version="${NODE_VERSION}" \
      ai.misaka.inator.node.upstream-npm.version="${NODE_UPSTREAM_NPM_VERSION}" \
      ai.misaka.inator.npm.version="${NPM_VERSION}" \
      ai.misaka.inator.npm.sha256="${NPM_SHA256}" \
      ai.misaka.inator.npm.override.tar.version="${NPM_OVERRIDE_TAR_VERSION}" \
      ai.misaka.inator.npm.override.tar.sha256="${NPM_OVERRIDE_TAR_SHA256}" \
      ai.misaka.inator.npm.override.ip-address.version="${NPM_OVERRIDE_IP_ADDRESS_VERSION}" \
      ai.misaka.inator.npm.override.ip-address.sha256="${NPM_OVERRIDE_IP_ADDRESS_SHA256}" \
      ai.misaka.inator.npm.override.brace-expansion.version="${NPM_OVERRIDE_BRACE_EXPANSION_VERSION}" \
      ai.misaka.inator.npm.override.brace-expansion.sha256="${NPM_OVERRIDE_BRACE_EXPANSION_SHA256}" \
      ai.misaka.inator.npm.override.undici.version="${NPM_OVERRIDE_UNDICI_VERSION}" \
      ai.misaka.inator.npm.override.undici.sha256="${NPM_OVERRIDE_UNDICI_SHA256}"

ADD --checksum=sha256:5dbb86c71d07a1957f2e90734092dd6a58bdcd9ebc2d8d41ca1c6e6a21d364e1 \
    https://registry.npmjs.org/npm/-/npm-12.0.2.tgz \
    /tmp/npm-12.0.2.tgz
ADD --checksum=sha256:bcedf25a21daecd1a18fb5e19ab855b7d79ec8ef1da175e8ba85cfc0ed0069d1 \
    https://registry.npmjs.org/tar/-/tar-7.5.21.tgz \
    /tmp/tar-7.5.21.tgz
ADD --checksum=sha256:ad1790063beea11a312c801df30d58e147de762f4f77787552376eb7424623e5 \
    https://registry.npmjs.org/ip-address/-/ip-address-10.3.1.tgz \
    /tmp/ip-address-10.3.1.tgz
ADD --checksum=sha256:ef8448ec78f20b692f04fa6d01f39b5ab34c66404bea3429f5a39c6c9e0be8b4 \
    https://registry.npmjs.org/brace-expansion/-/brace-expansion-5.0.12.tgz \
    /tmp/brace-expansion-5.0.12.tgz
ADD --checksum=sha256:e18191aac9c0ff43dac7fe9b10b7041a22d07addb7b66a6e8ac14a52a5b69b74 \
    https://registry.npmjs.org/undici/-/undici-6.28.1.tgz \
    /tmp/undici-6.28.1.tgz
COPY --link=true scripts/verify_npm_toolchain.mjs /tmp/verify_npm_toolchain.mjs

RUN set -eu; \
    test "$(npm --version)" = "${NODE_UPSTREAM_NPM_VERSION}"; \
    test "$(sha256sum /tmp/npm-12.0.2.tgz | awk '{ print $1 }')" = \
      "${NPM_SHA256}"; \
    test "$(sha256sum /tmp/tar-7.5.21.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_TAR_SHA256}"; \
    test "$(sha256sum /tmp/ip-address-10.3.1.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_IP_ADDRESS_SHA256}"; \
    test "$(sha256sum /tmp/brace-expansion-5.0.12.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_BRACE_EXPANSION_SHA256}"; \
    test "$(sha256sum /tmp/undici-6.28.1.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_UNDICI_SHA256}"; \
    npm_root=/usr/local/lib/node_modules/npm; \
    rm -rf "${npm_root}"; \
    mkdir -p "${npm_root}"; \
    tar --extract --gzip --file /tmp/npm-12.0.2.tgz \
      --directory "${npm_root}" --strip-components=1 --no-same-owner; \
    rm -rf "${npm_root}/node_modules/tar"; \
    mkdir -p "${npm_root}/node_modules/tar"; \
    tar --extract --gzip --file /tmp/tar-7.5.21.tgz \
      --directory "${npm_root}/node_modules/tar" \
      --strip-components=1 --no-same-owner; \
    rm -rf "${npm_root}/node_modules/ip-address"; \
    mkdir -p "${npm_root}/node_modules/ip-address"; \
    tar --extract --gzip --file /tmp/ip-address-10.3.1.tgz \
      --directory "${npm_root}/node_modules/ip-address" \
      --strip-components=1 --no-same-owner; \
    rm -rf "${npm_root}/node_modules/brace-expansion"; \
    mkdir -p "${npm_root}/node_modules/brace-expansion"; \
    tar --extract --gzip --file /tmp/brace-expansion-5.0.12.tgz \
      --directory "${npm_root}/node_modules/brace-expansion" \
      --strip-components=1 --no-same-owner; \
    rm -rf "${npm_root}/node_modules/undici"; \
    mkdir -p "${npm_root}/node_modules/undici"; \
    tar --extract --gzip --file /tmp/undici-6.28.1.tgz \
      --directory "${npm_root}/node_modules/undici" \
      --strip-components=1 --no-same-owner; \
    node /tmp/verify_npm_toolchain.mjs "${npm_root}" \
      "npm=${NPM_VERSION}" \
      "tar=${NPM_OVERRIDE_TAR_VERSION}" \
      "ip-address=${NPM_OVERRIDE_IP_ADDRESS_VERSION}" \
      "brace-expansion=${NPM_OVERRIDE_BRACE_EXPANSION_VERSION}" \
      "undici=${NPM_OVERRIDE_UNDICI_VERSION}" \
      "sigstore=${NPM_BUNDLED_SIGSTORE_VERSION}" \
      "picomatch=${NPM_BUNDLED_PICOMATCH_VERSION}"; \
    rm -f \
      /tmp/npm-12.0.2.tgz \
      /tmp/tar-7.5.21.tgz \
      /tmp/ip-address-10.3.1.tgz \
      /tmp/brace-expansion-5.0.12.tgz \
      /tmp/undici-6.28.1.tgz \
      /tmp/verify_npm_toolchain.mjs; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    test "$(npm --version)" = "${NPM_VERSION}"

FROM node-base AS node-runtime

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG NODE_RUNTIME_VERSION=22.23.2-r1
ARG NODE_VERSION=22.23.2

ENV NODE_ENV=production

USER root

LABEL org.opencontainers.image.title="inator3000 Node runtime" \
      org.opencontainers.image.description="Minimal non-root Node runtime for inator3000 workers" \
      org.opencontainers.image.version="${NODE_RUNTIME_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="node-runtime" \
      ai.misaka.inator.node.version="${NODE_VERSION}"

RUN set -eu; \
    rm -f \
      /usr/local/bin/corepack \
      /usr/local/bin/npm \
      /usr/local/bin/npx \
      /usr/local/bin/yarn \
      /usr/local/bin/yarnpkg; \
    rm -rf \
      /usr/local/include/node \
      /usr/local/lib/node_modules/corepack \
      /usr/local/lib/node_modules/npm \
      /usr/local/share/doc/node \
      /usr/local/share/man/man1/node.1 \
      /opt/yarn-*; \
    addgroup --system --gid 10001 app; \
    adduser --system --uid 10001 --ingroup app --no-create-home app; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    ! command -v corepack; \
    ! command -v npm; \
    ! command -v npx; \
    ! command -v yarn; \
    ! command -v yarnpkg

USER 10001:10001

FROM runtime AS python-node-runtime

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG PYTHON_NODE_RUNTIME_VERSION=python3.14.6-r2-node22.23.2-r1
ARG NODE_VERSION=22.23.2
ARG NODE_UPSTREAM_NPM_VERSION=10.9.8
ARG NODE_OPENSSL_VERSION=3.5.7
ARG NODE_CA_BUNDLE_SHA256
ARG NODE_SECURITY_EVIDENCE_SHA256

ENV NODE_ENV=production

USER root

COPY --link=true --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --link=true --from=node-runtime \
     /usr/share/inator3000/security/node-evidence.json \
     /usr/share/inator3000/security/node-evidence.json

LABEL org.opencontainers.image.title="inator3000 Python + Node runtime" \
      org.opencontainers.image.description="Non-root Python runtime with an exact Node worker binary" \
      org.opencontainers.image.version="${PYTHON_NODE_RUNTIME_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-node-runtime" \
      ai.misaka.inator.node.version="${NODE_VERSION}" \
      ai.misaka.inator.node.upstream-npm.version="${NODE_UPSTREAM_NPM_VERSION}" \
      ai.misaka.inator.node.openssl.version="${NODE_OPENSSL_VERSION}" \
      ai.misaka.inator.node.ca-bundle.sha256="${NODE_CA_BUNDLE_SHA256}" \
      ai.misaka.inator.security.node-evidence.sha256="${NODE_SECURITY_EVIDENCE_SHA256}"

RUN set -eu; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    test "$(node -p 'process.versions.openssl')" = "${NODE_OPENSSL_VERSION}"; \
    test "$(sha256sum /etc/ssl/certs/ca-certificates.crt | awk '{ print $1 }')" = \
      "${NODE_CA_BUNDLE_SHA256}"; \
    ! command -v corepack; \
    ! command -v npm; \
    ! command -v npx; \
    ! command -v yarn; \
    ! command -v yarnpkg

USER 10001:10001
