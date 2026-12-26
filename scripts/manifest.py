#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "versions.json"
SHA256_IMAGE = re.compile(r"^[a-z0-9][a-z0-9.:/_-]*@sha256:[0-9a-f]{64}$")
SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
PACKAGE_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,2}$")
DEBIAN_VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~_-]*$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
HTTPS_URL = re.compile(r"^https://[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$")
NPM_REGISTRY = "https://registry.npmjs.org"
# Debian packages of the Python base whose exact security builds are installed
# on top of the upstream image: those the upstream slim image still ships at an
# older build than Debian 13's security archive.
DEBIAN_SECURITY_PACKAGES = ("libc6", "libc-bin", "zlib1g", "passwd", "login.defs")
# The Node images use the upstream Debian 13 slim base too and get the same
# treatment for the packages it ships behind the security archive.
NODE_DEBIAN_SECURITY_PACKAGES = (
    "libc6",
    "libc-bin",
    "zlib1g",
    "passwd",
    "login.defs",
    "libssl3t64",
    "openssl-provider-legacy",
)
# The C toolchain the Python builder adds, so a dependency without a wheel for
# this CPython builds from source. Builder only: the runtimes never get it.
# gcc-14 and binutils pin the compiler and linker; their same-source
# dependencies (cpp-14, gcc-14-x86-64-linux-gnu, binutils-x86-64-linux-gnu)
# require those exact versions. libc6-dev must equal the base image's libc6,
# which the Dockerfile checks before installing; while debianSecurity carries
# libc6, that is the version it follows.
BUILDER_DEBIAN_PACKAGES = ("binutils", "gcc", "gcc-14", "libc6-dev")
# Shared libraries the Node binary needs that the Python runtime lacks; the
# hybrid installs them because it copies only the binary.
HYBRID_DEBIAN_PACKAGES = ("libatomic1",)


def _security_upgrades(
    document: object, *, name: str, packages: tuple[str, ...]
) -> dict[str, str]:
    if not isinstance(document, dict) or set(document) != set(packages):
        raise SystemExit(f"{name} must define exactly " + ", ".join(packages))
    for package in packages:
        if not DEBIAN_VERSION.fullmatch(str(document.get(package, ""))):
            raise SystemExit(f"{name}.{package} must be an exact Debian version")
    return {package: str(document[package]) for package in packages}


def _upgrade_list(upgrades: dict[str, str]) -> str:
    return ",".join(f"{package}={version}" for package, version in upgrades.items())
NPM_OVERRIDES = ("tar", "ip-address", "brace-expansion", "undici", "http-cache-semantics")
NPM_VERIFIED_BUNDLED = ("sigstore", "picomatch")
PYPI_FILES = "https://files.pythonhosted.org/packages/"
GITEA_AGENT_KIT_FILES = (
    "https://gitea.misaka.ai/api/packages/inator3000/pypi/files/inator-agent-kit/"
)


def _validate_npm_artifact(
    package: str,
    document: object,
) -> dict[str, object]:
    if not isinstance(document, dict):
        raise SystemExit(f"node.builder {package} artifact must be an object")
    version = str(document.get("version", ""))
    if not SEMVER.fullmatch(version):
        raise SystemExit(
            f"node.builder {package} version must be an exact semantic version"
        )
    expected_artifact = f"{NPM_REGISTRY}/{package}/-/{package}-{version}.tgz"
    if document.get("artifact") != expected_artifact:
        raise SystemExit(
            f"node.builder {package} artifact must be its exact npm registry tarball"
        )
    if not SHA256.fullmatch(str(document.get("sha256", ""))):
        raise SystemExit(
            f"node.builder {package} sha256 must be a full lowercase digest"
        )
    return document


def _validate_python_artifact(name: str, document: object) -> dict[str, object]:
    if not isinstance(document, dict) or set(document) != {
        "version",
        "artifact",
        "sha256",
    }:
        raise SystemExit(f"signer.{name} must define version, artifact, and sha256")
    if not PACKAGE_VERSION.fullmatch(str(document.get("version", ""))):
        raise SystemExit(f"signer.{name}.version must be exact semantic version")
    artifact = str(document.get("artifact", ""))
    if not artifact.startswith(PYPI_FILES) or not artifact.endswith(".whl"):
        raise SystemExit(f"signer.{name}.artifact must be an exact PyPI wheel URL")
    if not SHA256.fullmatch(str(document.get("sha256", ""))):
        raise SystemExit(f"signer.{name}.sha256 must be a full lowercase digest")
    return document


def load() -> dict[str, object]:
    document = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if document.get("schemaVersion") != 4:
        raise SystemExit("versions.json schemaVersion must be 4")
    python = document.get("python")
    uv = document.get("uv")
    openssl = document.get("openssl")
    node = document.get("node")
    ci_kit = document.get("ciKit")
    cosign = document.get("cosign")
    syft = document.get("syft")
    grype = document.get("grype")
    signer = document.get("signer")
    if (
        not isinstance(python, dict)
        or not isinstance(uv, dict)
        or not isinstance(openssl, dict)
        or not isinstance(node, dict)
    ):
        raise SystemExit(
            "versions.json must define python, uv, openssl, and node objects"
        )
    if (
        not isinstance(ci_kit, dict)
        or not isinstance(cosign, dict)
        or not isinstance(syft, dict)
        or not isinstance(grype, dict)
        or not isinstance(signer, dict)
    ):
        raise SystemExit(
            "versions.json must define ciKit, cosign, syft, grype, and signer objects"
        )
    if not SEMVER.fullmatch(str(python.get("version", ""))):
        raise SystemExit("python.version must be an exact semantic version")
    if not SHA256_IMAGE.fullmatch(str(python.get("image", ""))):
        raise SystemExit("python.image must be digest-pinned")
    if not SEMVER.fullmatch(str(uv.get("version", ""))):
        raise SystemExit("uv.version must be an exact semantic version")
    if not SHA256.fullmatch(str(uv.get("sha256", ""))):
        raise SystemExit("uv.sha256 must be a full lowercase digest")
    if not DEBIAN_VERSION.fullmatch(str(openssl.get("debianVersion", ""))):
        raise SystemExit("openssl.debianVersion must be an exact Debian version")
    _security_upgrades(
        document.get("debianSecurity"),
        name="debianSecurity",
        packages=DEBIAN_SECURITY_PACKAGES,
    )
    _security_upgrades(
        document.get("builderDebianPackages"),
        name="builderDebianPackages",
        packages=BUILDER_DEBIAN_PACKAGES,
    )
    _security_upgrades(
        node.get("debianSecurity"),
        name="node.debianSecurity",
        packages=NODE_DEBIAN_SECURITY_PACKAGES,
    )
    _security_upgrades(
        node.get("hybridDebianPackages"),
        name="node.hybridDebianPackages",
        packages=HYBRID_DEBIAN_PACKAGES,
    )
    revision = document.get("revision")
    if not isinstance(revision, int) or revision < 1:
        raise SystemExit("revision must be a positive integer")
    if not SEMVER.fullmatch(str(node.get("version", ""))):
        raise SystemExit("node.version must be an exact semantic version")
    if not SEMVER.fullmatch(str(node.get("upstreamNpmVersion", ""))):
        raise SystemExit("node.upstreamNpmVersion must be an exact semantic version")
    if not SEMVER.fullmatch(str(node.get("opensslVersion", ""))):
        raise SystemExit("node.opensslVersion must be an exact semantic version")
    if not SHA256.fullmatch(str(node.get("caBundleSha256", ""))):
        raise SystemExit("node.caBundleSha256 must be a full lowercase digest")
    if not SHA256_IMAGE.fullmatch(str(node.get("image", ""))):
        raise SystemExit("node.image must be digest-pinned")
    node_revision = node.get("revision")
    if not isinstance(node_revision, int) or node_revision < 1:
        raise SystemExit("node.revision must be a positive integer")
    node_builder = node.get("builder")
    if not isinstance(node_builder, dict):
        raise SystemExit("node.builder must be an object")
    _validate_npm_artifact("npm", node_builder.get("npm"))
    overrides = node_builder.get("overrides")
    if not isinstance(overrides, dict) or set(overrides) != set(NPM_OVERRIDES):
        raise SystemExit(
            "node.builder.overrides must define exactly tar, ip-address, "
            "brace-expansion, undici and http-cache-semantics"
        )
    for package in NPM_OVERRIDES:
        _validate_npm_artifact(package, overrides[package])
    bundled = node_builder.get("verifiedBundledDependencies")
    if not isinstance(bundled, dict) or set(bundled) != set(NPM_VERIFIED_BUNDLED):
        raise SystemExit(
            "node.builder.verifiedBundledDependencies must define exactly "
            "sigstore and picomatch"
        )
    for package in NPM_VERIFIED_BUNDLED:
        if not SEMVER.fullmatch(str(bundled.get(package, ""))):
            raise SystemExit(
                f"node.builder bundled {package} must be an exact semantic version"
            )
    if not COMMIT.fullmatch(str(ci_kit.get("revision", ""))):
        raise SystemExit("ciKit.revision must be a full commit SHA")
    ci_kit_uv = ci_kit.get("uv")
    if (
        not isinstance(ci_kit_uv, dict)
        or set(ci_kit_uv) != {"version", "sha256"}
        or not SEMVER.fullmatch(str(ci_kit_uv.get("version", "")))
        or not SHA256.fullmatch(str(ci_kit_uv.get("sha256", "")))
    ):
        raise SystemExit(
            "ciKit.uv must define exactly an exact version and the SHA-256 of "
            "its x86_64-unknown-linux-gnu release archive"
        )
    cosign_image = str(cosign.get("image", ""))
    if not cosign_image.startswith(
        "gcr.io/projectsigstore/cosign:v"
    ) or not SHA256_IMAGE.fullmatch(cosign_image):
        raise SystemExit("cosign.image must pin the official image by digest")
    if not SHA256.fullmatch(str(cosign.get("publicKeySha256", ""))):
        raise SystemExit("cosign.publicKeySha256 must be a full lowercase digest")
    public_key_hash = hashlib.sha256(
        (ROOT / "security/cosign.pub").read_bytes()
    ).hexdigest()
    if public_key_hash != cosign["publicKeySha256"]:
        raise SystemExit("cosign public key does not match its pinned digest")
    syft_image = str(syft.get("image", ""))
    if (
        set(syft) != {"image"}
        or not syft_image.startswith("anchore/syft:v")
        or not SHA256_IMAGE.fullmatch(syft_image)
    ):
        raise SystemExit("syft.image must pin the versioned official image by digest")
    grype_image = str(grype.get("image", ""))
    if not re.fullmatch(
        r"anchore/grype:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}",
        grype_image,
    ) or not SHA256_IMAGE.fullmatch(grype_image):
        raise SystemExit("grype.image must pin the official scanner by digest")
    if set(grype) != {"image", "database"}:
        raise SystemExit("grype must define exactly image and database")
    grype_database = grype.get("database")
    if not isinstance(grype_database, dict) or set(grype_database) != {
        "schemaVersion",
        "built",
        "url",
        "sha256",
    }:
        raise SystemExit(
            "grype.database must define schemaVersion, built, url, and sha256"
        )
    if not re.fullmatch(
        r"v6\.[0-9]+\.[0-9]+", str(grype_database.get("schemaVersion", ""))
    ):
        raise SystemExit("grype.database.schemaVersion must be exact")
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z",
        str(grype_database.get("built", "")),
    ):
        raise SystemExit("grype.database.built must be an exact UTC timestamp")
    grype_database_url = str(grype_database.get("url", ""))
    if (
        not HTTPS_URL.fullmatch(grype_database_url)
        or not grype_database_url.startswith("https://grype.anchore.io/databases/v6/")
        or not grype_database_url.endswith(".tar.zst")
    ):
        raise SystemExit("grype.database.url must pin an official v6 archive")
    if not SHA256.fullmatch(str(grype_database.get("sha256", ""))):
        raise SystemExit("grype.database.sha256 must be a full lowercase digest")
    if set(signer) != {"revision", "agentKit", "cryptography", "cffi", "pycparser"}:
        raise SystemExit("signer manifest fields do not match schema 4")
    signer_revision = signer.get("revision")
    if not isinstance(signer_revision, int) or signer_revision < 1:
        raise SystemExit("signer.revision must be a positive integer")
    agent_kit = signer.get("agentKit")
    if not isinstance(agent_kit, dict) or set(agent_kit) != {
        "version",
        "revision",
        "artifact",
        "sha256",
    }:
        raise SystemExit(
            "signer.agentKit must define version, source revision, artifact, and sha256"
        )
    if not SEMVER.fullmatch(str(agent_kit.get("version", ""))):
        raise SystemExit("signer.agentKit.version must be exact semantic version")
    if not COMMIT.fullmatch(str(agent_kit.get("revision", ""))):
        raise SystemExit("signer.agentKit.revision must be a full commit SHA")
    expected_agent_kit_artifact = (
        f"{GITEA_AGENT_KIT_FILES}{agent_kit['version']}/"
        f"inator_agent_kit-{agent_kit['version']}-py3-none-any.whl"
    )
    if agent_kit.get("artifact") != expected_agent_kit_artifact:
        raise SystemExit(
            "signer.agentKit.artifact must be the exact inator3000 registry wheel"
        )
    if not SHA256.fullmatch(str(agent_kit.get("sha256", ""))):
        raise SystemExit("signer.agentKit.sha256 must be a full lowercase digest")
    for package in ("cryptography", "cffi", "pycparser"):
        _validate_python_artifact(package, signer.get(package))
    return document


def values(document: dict[str, object]) -> dict[str, str]:
    python = document["python"]
    uv = document["uv"]
    openssl = document["openssl"]
    debian_security = document["debianSecurity"]
    node = document["node"]
    ci_kit = document["ciKit"]
    cosign = document["cosign"]
    syft = document["syft"]
    grype = document["grype"]
    signer = document["signer"]
    assert isinstance(python, dict)
    assert isinstance(uv, dict)
    assert isinstance(openssl, dict)
    assert isinstance(debian_security, dict)
    assert isinstance(node, dict)
    assert isinstance(ci_kit, dict)
    assert isinstance(cosign, dict)
    assert isinstance(syft, dict)
    assert isinstance(grype, dict)
    assert isinstance(signer, dict)
    python_version = str(python["version"])
    uv_version = str(uv["version"])
    uv_sha256 = str(uv["sha256"])
    revision = str(document["revision"])
    node_version = str(node["version"])
    upstream_npm_version = str(node["upstreamNpmVersion"])
    node_builder = node["builder"]
    assert isinstance(node_builder, dict)
    npm = node_builder["npm"]
    overrides = node_builder["overrides"]
    bundled = node_builder["verifiedBundledDependencies"]
    assert isinstance(npm, dict)
    assert isinstance(overrides, dict)
    assert isinstance(bundled, dict)
    tar_override = overrides["tar"]
    ip_address_override = overrides["ip-address"]
    brace_expansion_override = overrides["brace-expansion"]
    undici_override = overrides["undici"]
    http_cache_semantics_override = overrides["http-cache-semantics"]
    assert isinstance(tar_override, dict)
    assert isinstance(ip_address_override, dict)
    assert isinstance(brace_expansion_override, dict)
    assert isinstance(undici_override, dict)
    assert isinstance(http_cache_semantics_override, dict)
    npm_version = str(npm["version"])
    node_revision = str(node["revision"])
    agent_kit = signer["agentKit"]
    cryptography = signer["cryptography"]
    cffi = signer["cffi"]
    pycparser = signer["pycparser"]
    assert isinstance(agent_kit, dict)
    assert isinstance(cryptography, dict)
    assert isinstance(cffi, dict)
    assert isinstance(pycparser, dict)
    signer_revision = str(signer["revision"])
    grype_database = grype["database"]
    assert isinstance(grype_database, dict)
    evidence_sha256 = hashlib.sha256(
        (ROOT / "security/evidence.json").read_bytes()
    ).hexdigest()
    node_evidence_sha256 = hashlib.sha256(
        (ROOT / "security/node-evidence.json").read_bytes()
    ).hexdigest()
    return {
        "PYTHON_VERSION": python_version,
        "PYTHON_IMAGE": str(python["image"]),
        "UV_VERSION": uv_version,
        "UV_SHA256": uv_sha256,
        "OPENSSL_DEBIAN_VERSION": str(openssl["debianVersion"]),
        "DEBIAN_SECURITY_UPGRADES": _upgrade_list(
            _security_upgrades(
                debian_security,
                name="debianSecurity",
                packages=DEBIAN_SECURITY_PACKAGES,
            )
        ),
        "BUILDER_DEBIAN_PACKAGES": _upgrade_list(
            _security_upgrades(
                document["builderDebianPackages"],
                name="builderDebianPackages",
                packages=BUILDER_DEBIAN_PACKAGES,
            )
        ),
        "NODE_DEBIAN_SECURITY_UPGRADES": _upgrade_list(
            _security_upgrades(
                node["debianSecurity"],
                name="node.debianSecurity",
                packages=NODE_DEBIAN_SECURITY_PACKAGES,
            )
        ),
        "PYTHON_NODE_DEBIAN_PACKAGES": _upgrade_list(
            _security_upgrades(
                node["hybridDebianPackages"],
                name="node.hybridDebianPackages",
                packages=HYBRID_DEBIAN_PACKAGES,
            )
        ),
        "SECURITY_EVIDENCE_SHA256": evidence_sha256,
        "BASE_REVISION": revision,
        "PYTHON_REVISION": revision,
        "RUNTIME_VERSION": f"{python_version}-r{revision}",
        "BUILDER_VERSION": f"{python_version}-uv{uv_version}-r{revision}",
        "RELEASE_TAG": f"python-{python_version}-r{revision}",
        "PYTHON_RELEASE_TAG": f"python-{python_version}-r{revision}",
        "RUNTIME_TAG": f"{python_version}-r{revision}",
        "BUILDER_TAG": f"{python_version}-uv{uv_version}-r{revision}",
        "NODE_VERSION": node_version,
        "NODE_IMAGE": str(node["image"]),
        "NODE_UPSTREAM_NPM_VERSION": upstream_npm_version,
        "NPM_VERSION": npm_version,
        "NPM_ARTIFACT": str(npm["artifact"]),
        "NPM_SHA256": str(npm["sha256"]),
        "NPM_OVERRIDE_TAR_VERSION": str(tar_override["version"]),
        "NPM_OVERRIDE_TAR_ARTIFACT": str(tar_override["artifact"]),
        "NPM_OVERRIDE_TAR_SHA256": str(tar_override["sha256"]),
        "NPM_OVERRIDE_IP_ADDRESS_VERSION": str(ip_address_override["version"]),
        "NPM_OVERRIDE_IP_ADDRESS_ARTIFACT": str(ip_address_override["artifact"]),
        "NPM_OVERRIDE_IP_ADDRESS_SHA256": str(ip_address_override["sha256"]),
        "NPM_OVERRIDE_BRACE_EXPANSION_VERSION": str(
            brace_expansion_override["version"]
        ),
        "NPM_OVERRIDE_BRACE_EXPANSION_ARTIFACT": str(
            brace_expansion_override["artifact"]
        ),
        "NPM_OVERRIDE_BRACE_EXPANSION_SHA256": str(brace_expansion_override["sha256"]),
        "NPM_OVERRIDE_UNDICI_VERSION": str(undici_override["version"]),
        "NPM_OVERRIDE_UNDICI_ARTIFACT": str(undici_override["artifact"]),
        "NPM_OVERRIDE_UNDICI_SHA256": str(undici_override["sha256"]),
        "NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_VERSION": str(
            http_cache_semantics_override["version"]
        ),
        "NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_ARTIFACT": str(
            http_cache_semantics_override["artifact"]
        ),
        "NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256": str(
            http_cache_semantics_override["sha256"]
        ),
        "NPM_BUNDLED_SIGSTORE_VERSION": str(bundled["sigstore"]),
        "NPM_BUNDLED_PICOMATCH_VERSION": str(bundled["picomatch"]),
        "NODE_OPENSSL_VERSION": str(node["opensslVersion"]),
        "NODE_CA_BUNDLE_SHA256": str(node["caBundleSha256"]),
        "NODE_REVISION": node_revision,
        "NODE_SECURITY_EVIDENCE_SHA256": node_evidence_sha256,
        "NODE_RELEASE_TAG": f"node-{node_version}-r{node_revision}",
        "NODE_RUNTIME_VERSION": f"{node_version}-r{node_revision}",
        "NODE_BUILDER_VERSION": (f"{node_version}-npm{npm_version}-r{node_revision}"),
        "NODE_RUNTIME_TAG": f"{node_version}-r{node_revision}",
        "NODE_BUILDER_TAG": (f"{node_version}-npm{npm_version}-r{node_revision}"),
        "PYTHON_NODE_RUNTIME_VERSION": (
            f"python{python_version}-r{revision}-node{node_version}-r{node_revision}"
        ),
        "PYTHON_NODE_RUNTIME_TAG": (
            f"python{python_version}-r{revision}-node{node_version}-r{node_revision}"
        ),
        "CI_KIT_REVISION": str(ci_kit["revision"]),
        "CI_KIT_UV_VERSION": str(ci_kit["uv"]["version"]),
        "CI_KIT_UV_SHA256": str(ci_kit["uv"]["sha256"]),
        "COSIGN_IMAGE": str(cosign["image"]),
        "COSIGN_PUBLIC_KEY_SHA256": str(cosign["publicKeySha256"]),
        "SYFT_IMAGE": str(syft["image"]),
        "GRYPE_IMAGE": str(grype["image"]),
        "GRYPE_DB_SCHEMA": str(grype_database["schemaVersion"]),
        "GRYPE_DB_BUILT": str(grype_database["built"]),
        "GRYPE_DB_URL": str(grype_database["url"]),
        "GRYPE_DB_SHA256": str(grype_database["sha256"]),
        "SIGNER_REVISION": signer_revision,
        "SIGNER_VERSION": f"{python_version}-agent-kit{agent_kit['version']}-r{signer_revision}",
        "SIGNER_RELEASE_TAG": f"signer-{python_version}-r{signer_revision}",
        "SIGNER_TAG": f"{python_version}-agent-kit{agent_kit['version']}-r{signer_revision}",
        "SIGNER_AGENT_KIT_VERSION": str(agent_kit["version"]),
        "SIGNER_AGENT_KIT_REVISION": str(agent_kit["revision"]),
        "SIGNER_AGENT_KIT_ARTIFACT": str(agent_kit["artifact"]),
        "SIGNER_AGENT_KIT_SHA256": str(agent_kit["sha256"]),
        "SIGNER_CRYPTOGRAPHY_VERSION": str(cryptography["version"]),
        "SIGNER_CRYPTOGRAPHY_ARTIFACT": str(cryptography["artifact"]),
        "SIGNER_CRYPTOGRAPHY_SHA256": str(cryptography["sha256"]),
        "SIGNER_CFFI_VERSION": str(cffi["version"]),
        "SIGNER_CFFI_ARTIFACT": str(cffi["artifact"]),
        "SIGNER_CFFI_SHA256": str(cffi["sha256"]),
        "SIGNER_PYCPARSER_VERSION": str(pycparser["version"]),
        "SIGNER_PYCPARSER_ARTIFACT": str(pycparser["artifact"]),
        "SIGNER_PYCPARSER_SHA256": str(pycparser["sha256"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "format",
        choices=(
            "json",
            "shell",
            "release-tag",
            "runtime-tag",
            "builder-tag",
            "python-release-tag",
            "node-release-tag",
            "node-runtime-tag",
            "node-builder-tag",
            "python-node-runtime-tag",
            "signer-release-tag",
            "signer-tag",
        ),
    )
    args = parser.parse_args()
    resolved = values(load())
    if args.format == "json":
        print(json.dumps(resolved, sort_keys=True))
    elif args.format == "shell":
        for key, value in resolved.items():
            if not re.fullmatch(r"[A-Za-z0-9_./:@+~=,-]+", value):
                raise SystemExit(f"{key} contains unsafe shell characters")
            print(f"{key}={value}")
    elif args.format in {"release-tag", "python-release-tag"}:
        print(resolved["RELEASE_TAG"])
    elif args.format == "runtime-tag":
        print(resolved["RUNTIME_TAG"])
    elif args.format == "builder-tag":
        print(resolved["BUILDER_TAG"])
    elif args.format == "node-release-tag":
        print(resolved["NODE_RELEASE_TAG"])
    elif args.format == "node-runtime-tag":
        print(resolved["NODE_RUNTIME_TAG"])
    elif args.format == "node-builder-tag":
        print(resolved["NODE_BUILDER_TAG"])
    elif args.format == "signer-release-tag":
        print(resolved["SIGNER_RELEASE_TAG"])
    elif args.format == "signer-tag":
        print(resolved["SIGNER_TAG"])
    else:
        print(resolved["PYTHON_NODE_RUNTIME_TAG"])


if __name__ == "__main__":
    main()
