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
DEBIAN_VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~_-]*$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
NPM_REGISTRY = "https://registry.npmjs.org"
NPM_OVERRIDES = ("tar", "ip-address", "brace-expansion")
NPM_VERIFIED_BUNDLED = ("sigstore", "picomatch")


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


def load() -> dict[str, object]:
    document = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if document.get("schemaVersion") != 3:
        raise SystemExit("versions.json schemaVersion must be 3")
    python = document.get("python")
    uv = document.get("uv")
    openssl = document.get("openssl")
    node = document.get("node")
    ci_kit = document.get("ciKit")
    cosign = document.get("cosign")
    grype = document.get("grype")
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
        or not isinstance(grype, dict)
    ):
        raise SystemExit(
            "versions.json must define ciKit, cosign, and grype objects"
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
    revision = document.get("revision")
    if not isinstance(revision, int) or revision < 1:
        raise SystemExit("revision must be a positive integer")
    if not SEMVER.fullmatch(str(node.get("version", ""))):
        raise SystemExit("node.version must be an exact semantic version")
    if not SEMVER.fullmatch(str(node.get("upstreamNpmVersion", ""))):
        raise SystemExit(
            "node.upstreamNpmVersion must be an exact semantic version"
        )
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
            "and brace-expansion"
        )
    for package in NPM_OVERRIDES:
        _validate_npm_artifact(package, overrides[package])
    bundled = node_builder.get("verifiedBundledDependencies")
    if not isinstance(bundled, dict) or set(bundled) != set(
        NPM_VERIFIED_BUNDLED
    ):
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
    cosign_image = str(cosign.get("image", ""))
    if (
        not cosign_image.startswith("gcr.io/projectsigstore/cosign:v")
        or not SHA256_IMAGE.fullmatch(cosign_image)
    ):
        raise SystemExit("cosign.image must pin the official image by digest")
    if not SHA256.fullmatch(str(cosign.get("publicKeySha256", ""))):
        raise SystemExit("cosign.publicKeySha256 must be a full lowercase digest")
    public_key_hash = hashlib.sha256(
        (ROOT / "security/cosign.pub").read_bytes()
    ).hexdigest()
    if public_key_hash != cosign["publicKeySha256"]:
        raise SystemExit("cosign public key does not match its pinned digest")
    grype_image = str(grype.get("image", ""))
    if not grype_image.startswith("anchore/grype@sha256:") or not SHA256_IMAGE.fullmatch(
        grype_image
    ):
        raise SystemExit("grype.image must pin the official scanner by digest")
    return document


def values(document: dict[str, object]) -> dict[str, str]:
    python = document["python"]
    uv = document["uv"]
    openssl = document["openssl"]
    node = document["node"]
    ci_kit = document["ciKit"]
    cosign = document["cosign"]
    grype = document["grype"]
    assert isinstance(python, dict)
    assert isinstance(uv, dict)
    assert isinstance(openssl, dict)
    assert isinstance(node, dict)
    assert isinstance(ci_kit, dict)
    assert isinstance(cosign, dict)
    assert isinstance(grype, dict)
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
    assert isinstance(tar_override, dict)
    assert isinstance(ip_address_override, dict)
    assert isinstance(brace_expansion_override, dict)
    npm_version = str(npm["version"])
    node_revision = str(node["revision"])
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
        "NPM_OVERRIDE_IP_ADDRESS_VERSION": str(
            ip_address_override["version"]
        ),
        "NPM_OVERRIDE_IP_ADDRESS_ARTIFACT": str(
            ip_address_override["artifact"]
        ),
        "NPM_OVERRIDE_IP_ADDRESS_SHA256": str(
            ip_address_override["sha256"]
        ),
        "NPM_OVERRIDE_BRACE_EXPANSION_VERSION": str(
            brace_expansion_override["version"]
        ),
        "NPM_OVERRIDE_BRACE_EXPANSION_ARTIFACT": str(
            brace_expansion_override["artifact"]
        ),
        "NPM_OVERRIDE_BRACE_EXPANSION_SHA256": str(
            brace_expansion_override["sha256"]
        ),
        "NPM_BUNDLED_SIGSTORE_VERSION": str(bundled["sigstore"]),
        "NPM_BUNDLED_PICOMATCH_VERSION": str(bundled["picomatch"]),
        "NODE_OPENSSL_VERSION": str(node["opensslVersion"]),
        "NODE_CA_BUNDLE_SHA256": str(node["caBundleSha256"]),
        "NODE_REVISION": node_revision,
        "NODE_SECURITY_EVIDENCE_SHA256": node_evidence_sha256,
        "NODE_RELEASE_TAG": f"node-{node_version}-r{node_revision}",
        "NODE_RUNTIME_VERSION": f"{node_version}-r{node_revision}",
        "NODE_BUILDER_VERSION": (
            f"{node_version}-npm{npm_version}-r{node_revision}"
        ),
        "NODE_RUNTIME_TAG": f"{node_version}-r{node_revision}",
        "NODE_BUILDER_TAG": (
            f"{node_version}-npm{npm_version}-r{node_revision}"
        ),
        "PYTHON_NODE_RUNTIME_VERSION": (
            f"python{python_version}-r{revision}-"
            f"node{node_version}-r{node_revision}"
        ),
        "PYTHON_NODE_RUNTIME_TAG": (
            f"python{python_version}-r{revision}-"
            f"node{node_version}-r{node_revision}"
        ),
        "CI_KIT_REVISION": str(ci_kit["revision"]),
        "COSIGN_IMAGE": str(cosign["image"]),
        "COSIGN_PUBLIC_KEY_SHA256": str(cosign["publicKeySha256"]),
        "GRYPE_IMAGE": str(grype["image"]),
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
        ),
    )
    args = parser.parse_args()
    resolved = values(load())
    if args.format == "json":
        print(json.dumps(resolved, sort_keys=True))
    elif args.format == "shell":
        for key, value in resolved.items():
            if not re.fullmatch(r"[A-Za-z0-9_./:@+~-]+", value):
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
    else:
        print(resolved["PYTHON_NODE_RUNTIME_TAG"])


if __name__ == "__main__":
    main()
