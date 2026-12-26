# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

ARG PYTHON_IMAGE=python:3.15.2-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ARG NODE_IMAGE=node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e

FROM ${PYTHON_IMAGE} AS python-base

FROM python-base AS patched-python

ARG IMAGE_REVISION
ARG OPENSSL_DEBIAN_VERSION=3.5.10-1~deb13u1
# Exact Debian security builds installed over the upstream slim image, as
# "package=version" pairs; the manifest is the source of truth.
ARG DEBIAN_SECURITY_UPGRADES=libc6=2.41-12+deb13u6,libc-bin=2.41-12+deb13u6,zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1,passwd=1:4.17.5-0+deb13u1,login.defs=1:4.17.5-0+deb13u1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random

LABEL org.opencontainers.image.source="https://github.com/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.python.version="3.15.2" \
      ai.misaka.inator.python.upstream="python:3.15.2-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928" \
      ai.misaka.inator.openssl.debian-version="${OPENSSL_DEBIAN_VERSION}" \
      ai.misaka.inator.debian.security-upgrades="${DEBIAN_SECURITY_UPGRADES}"

COPY security/evidence.json /usr/share/inator3000/security/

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
    chmod 0444 /usr/share/inator3000/security/evidence.json

FROM patched-python AS runtime

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG RUNTIME_VERSION=3.15.2-r16
ARG SECURITY_EVIDENCE_SHA256

LABEL org.opencontainers.image.title="inator3000 Python runtime" \
      org.opencontainers.image.description="Hardened shared Python runtime for inator3000 applications" \
      org.opencontainers.image.version="${RUNTIME_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-runtime" \
      ai.misaka.inator.security.evidence.sha256="${SECURITY_EVIDENCE_SHA256}"

# The standard library ships compiled, as unchecked-hash .pyc (#18). This
# image sets PYTHONDONTWRITEBYTECODE=1 and consumers run it read-only, so
# without shipped bytecode every process, including the app healthcheck every
# 10 s, compiles each stdlib module it imports again. The sources never change
# in this image, so no mtime check is needed. The tk modules are skipped: the
# slim base has no Tk, so they never import.
RUN set -eu; \
    stdlib="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')"; \
    purelib="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"; \
    test -d "${stdlib}/encodings"; \
    test -d "${purelib}"; \
    rm -rf "${purelib}/pip" "${purelib}"/pip-*.dist-info "${stdlib}/ensurepip"; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*; \
    find "${stdlib}" -type d -name __pycache__ -prune -exec rm -rf '{}' +; \
    if python -m pip --version >/dev/null 2>&1; then \
      echo "pip must not be present in the runtime image" >&2; \
      exit 1; \
    fi; \
    python -m compileall -q -j 0 \
      --invalidation-mode unchecked-hash \
      -x '/(idlelib|tkinter|turtledemo)/' \
      "${stdlib}"; \
    addgroup --system --gid 10001 app; \
    adduser --system --uid 10001 --ingroup app --no-create-home app

USER 10001:10001

FROM patched-python AS builder

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG BUILDER_VERSION=3.15.2-uv0.13.7-r16
ARG UV_VERSION=0.13.7
ARG UV_SHA256
ARG SECURITY_EVIDENCE_SHA256
# The C toolchain for dependencies that publish no wheel for this CPython, as
# "package=version" pairs; the manifest is the source of truth. The runtime
# images never get it.
ARG BUILDER_DEBIAN_PACKAGES=binutils=2.44-3,gcc=4:14.2.0-1,gcc-14=14.2.0-19,libc6-dev=2.41-12+deb13u6

LABEL org.opencontainers.image.title="inator3000 Python builder" \
      org.opencontainers.image.description="Pinned Python and uv builder for inator3000 applications" \
      org.opencontainers.image.version="${BUILDER_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.runtime.kind="python-builder" \
      ai.misaka.inator.uv.version="${UV_VERSION}" \
      ai.misaka.inator.uv.sha256="${UV_SHA256}" \
      ai.misaka.inator.builder.debian-packages="${BUILDER_DEBIAN_PACKAGES}" \
      ai.misaka.inator.security.evidence.sha256="${SECURITY_EVIDENCE_SHA256}"

RUN set -eu; \
    test -n "${BUILDER_DEBIAN_PACKAGES}"; \
    builder_packages="$(printf '%s' "${BUILDER_DEBIAN_PACKAGES}" | tr ',' ' ')"; \
    libc6_dev_pin="$(printf '%s\n' ${builder_packages} | sed -n 's/^libc6-dev=//p')"; \
    base_libc6="$(dpkg-query -W -f='${Version}' libc6)"; \
    if [ "${libc6_dev_pin}" != "${base_libc6}" ]; then \
      echo "builderDebianPackages.libc6-dev ${libc6_dev_pin} must equal the base libc6 ${base_libc6}" >&2; \
      exit 1; \
    fi; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      --no-install-recommends \
      ${builder_packages}; \
    for spec in ${builder_packages}; do \
      test "$(dpkg-query -W -f='${Version}' "${spec%%=*}")" = "${spec#*=}"; \
    done; \
    rm -rf /var/lib/apt/lists/*; \
    printf '#include <Python.h>\nint main(void) { return Py_IsInitialized(); }\n' \
      > /tmp/python-header-probe.c; \
    gcc -fsyntax-only $(python3-config --includes) /tmp/python-header-probe.c; \
    rm -f /tmp/python-header-probe.c; \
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
    stdlib="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')"; \
    purelib="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"; \
    test -d "${stdlib}/encodings"; \
    test -d "${purelib}"; \
    rm -rf "${purelib}/pip" "${purelib}"/pip-*.dist-info "${stdlib}/ensurepip"; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*; \
    rm -f /usr/bin/openssl; \
    chmod 0444 /usr/share/inator3000/signer-runtime/versions.json; \
    find "${stdlib}" -type d -name __pycache__ -prune -exec rm -rf '{}' +; \
    addgroup --system --gid 10002 signer; \
    adduser --system --uid 10002 --ingroup signer --no-create-home signer; \
    rm -f /var/cache/ldconfig/aux-cache; \
    ! python -m pip --version

USER 10002:10002

ENTRYPOINT ["/usr/local/bin/inator-signer"]
CMD ["self-test"]

FROM ${NODE_IMAGE} AS node-base

ARG IMAGE_REVISION
ARG NODE_VERSION=26.15.1
ARG NODE_UPSTREAM_NPM_VERSION=11.21.3
ARG NODE_OPENSSL_VERSION=3.5.10
ARG NODE_CA_BUNDLE_SHA256
ARG NODE_SECURITY_EVIDENCE_SHA256
# Exact Debian 13 security builds installed over the upstream Node slim image.
ARG NODE_DEBIAN_SECURITY_UPGRADES=libc6=2.41-12+deb13u6,libc-bin=2.41-12+deb13u6,zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1,passwd=1:4.17.5-0+deb13u1,login.defs=1:4.17.5-0+deb13u1,libssl3t64=3.5.10-1~deb13u1,openssl-provider-legacy=3.5.10-1~deb13u1

LABEL org.opencontainers.image.source="https://github.com/inator3000/runtime-images" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      ai.misaka.inator.node.version="${NODE_VERSION}" \
      ai.misaka.inator.node.upstream="node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e" \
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
ARG NODE_BUILDER_VERSION=26.15.1-npm12.0.2-r15
ARG NODE_VERSION=26.15.1
ARG NODE_UPSTREAM_NPM_VERSION=11.21.3
ARG NPM_VERSION=12.0.2
ARG NPM_SHA256=5dbb86c71d07a1957f2e90734092dd6a58bdcd9ebc2d8d41ca1c6e6a21d364e1
ARG NPM_OVERRIDE_TAR_VERSION=7.5.21
ARG NPM_OVERRIDE_TAR_SHA256=bcedf25a21daecd1a18fb5e19ab855b7d79ec8ef1da175e8ba85cfc0ed0069d1
ARG NPM_OVERRIDE_IP_ADDRESS_VERSION=10.3.1
ARG NPM_OVERRIDE_IP_ADDRESS_SHA256=ad1790063beea11a312c801df30d58e147de762f4f77787552376eb7424623e5
ARG NPM_OVERRIDE_BRACE_EXPANSION_VERSION=5.0.12
ARG NPM_OVERRIDE_BRACE_EXPANSION_SHA256=ef8448ec78f20b692f04fa6d01f39b5ab34c66404bea3429f5a39c6c9e0be8b4
ARG NPM_OVERRIDE_UNDICI_VERSION=6.29.1
ARG NPM_OVERRIDE_UNDICI_SHA256=29c4b8e0b2d86cb8795571c1959012ce057a14ecfd34858335f47c31e770a04f
ARG NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION=4.3.0
ARG NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256=d75e1e6a11587954da5e2f0e2b5c4b397a16d28cc2f7bdf64e9027fc2fe593ee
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
      ai.misaka.inator.npm.override.undici.sha256="${NPM_OVERRIDE_UNDICI_SHA256}" \
      ai.misaka.inator.npm.override.http-cache-semantics.version="${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION}" \
      ai.misaka.inator.npm.override.http-cache-semantics.sha256="${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256}"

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
ADD --checksum=sha256:29c4b8e0b2d86cb8795571c1959012ce057a14ecfd34858335f47c31e770a04f \
    https://registry.npmjs.org/undici/-/undici-6.29.1.tgz \
    /tmp/undici-6.29.1.tgz
ADD --checksum=sha256:d75e1e6a11587954da5e2f0e2b5c4b397a16d28cc2f7bdf64e9027fc2fe593ee \
    https://registry.npmjs.org/http-cache-semantics/-/http-cache-semantics-4.3.0.tgz \
    /tmp/http-cache-semantics-4.3.0.tgz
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
    test "$(sha256sum /tmp/undici-6.29.1.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_UNDICI_SHA256}"; \
    test "$(sha256sum /tmp/http-cache-semantics-4.3.0.tgz | awk '{ print $1 }')" = \
      "${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256}"; \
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
    tar --extract --gzip --file /tmp/undici-6.29.1.tgz \
      --directory "${npm_root}/node_modules/undici" \
      --strip-components=1 --no-same-owner; \
    rm -rf "${npm_root}/node_modules/http-cache-semantics"; \
    mkdir -p "${npm_root}/node_modules/http-cache-semantics"; \
    tar --extract --gzip --file /tmp/http-cache-semantics-4.3.0.tgz \
      --directory "${npm_root}/node_modules/http-cache-semantics" \
      --strip-components=1 --no-same-owner; \
    node /tmp/verify_npm_toolchain.mjs "${npm_root}" \
      "npm=${NPM_VERSION}" \
      "tar=${NPM_OVERRIDE_TAR_VERSION}" \
      "ip-address=${NPM_OVERRIDE_IP_ADDRESS_VERSION}" \
      "brace-expansion=${NPM_OVERRIDE_BRACE_EXPANSION_VERSION}" \
      "undici=${NPM_OVERRIDE_UNDICI_VERSION}" \
      "http-cache-semantics=${NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION}" \
      "sigstore=${NPM_BUNDLED_SIGSTORE_VERSION}" \
      "picomatch=${NPM_BUNDLED_PICOMATCH_VERSION}"; \
    rm -f \
      /tmp/npm-12.0.2.tgz \
      /tmp/tar-7.5.21.tgz \
      /tmp/ip-address-10.3.1.tgz \
      /tmp/brace-expansion-5.0.12.tgz \
      /tmp/undici-6.29.1.tgz \
      /tmp/http-cache-semantics-4.3.0.tgz \
      /tmp/verify_npm_toolchain.mjs; \
    test "$(node --version)" = "v${NODE_VERSION}"; \
    test "$(npm --version)" = "${NPM_VERSION}"

FROM node-base AS node-runtime

ARG IMAGE_REVISION
ARG RELEASE_RUNNER_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_SHA256
ARG RELEASE_AUTHORITY_EVIDENCE_URI
ARG NODE_RUNTIME_VERSION=26.15.1-r15
ARG NODE_VERSION=26.15.1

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
ARG PYTHON_NODE_RUNTIME_VERSION=python3.15.2-r16-node26.15.1-r15
ARG NODE_VERSION=26.15.1
ARG NODE_UPSTREAM_NPM_VERSION=11.21.3
ARG NODE_OPENSSL_VERSION=3.5.10
ARG NODE_CA_BUNDLE_SHA256
ARG NODE_SECURITY_EVIDENCE_SHA256
# Shared libraries the Node binary links that the Python base does not ship
# (Node 26 needs libatomic.so.1), as "package=version" pairs from the manifest.
ARG PYTHON_NODE_DEBIAN_PACKAGES=libatomic1=14.2.0-19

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
      ai.misaka.inator.security.node-evidence.sha256="${NODE_SECURITY_EVIDENCE_SHA256}" \
      ai.misaka.inator.node.debian-packages="${PYTHON_NODE_DEBIAN_PACKAGES}"

RUN set -eu; \
    test -n "${PYTHON_NODE_DEBIAN_PACKAGES}"; \
    node_packages="$(printf '%s' "${PYTHON_NODE_DEBIAN_PACKAGES}" | tr ',' ' ')"; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      --no-install-recommends \
      ${node_packages}; \
    for spec in ${node_packages}; do \
      test "$(dpkg-query -W -f='${Version}' "${spec%%=*}")" = "${spec#*=}"; \
    done; \
    rm -rf /var/lib/apt/lists/*; \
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
