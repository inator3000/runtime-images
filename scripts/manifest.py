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


def load() -> dict[str, object]:
    document = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if document.get("schemaVersion") != 1:
        raise SystemExit("versions.json schemaVersion must be 1")
    python = document.get("python")
    uv = document.get("uv")
    openssl = document.get("openssl")
    ci_kit = document.get("ciKit")
    cosign = document.get("cosign")
    grype = document.get("grype")
    if (
        not isinstance(python, dict)
        or not isinstance(uv, dict)
        or not isinstance(openssl, dict)
    ):
        raise SystemExit(
            "versions.json must define python, uv, and openssl objects"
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
    ci_kit = document["ciKit"]
    cosign = document["cosign"]
    grype = document["grype"]
    assert isinstance(python, dict)
    assert isinstance(uv, dict)
    assert isinstance(openssl, dict)
    assert isinstance(ci_kit, dict)
    assert isinstance(cosign, dict)
    assert isinstance(grype, dict)
    python_version = str(python["version"])
    uv_version = str(uv["version"])
    uv_sha256 = str(uv["sha256"])
    revision = str(document["revision"])
    evidence_sha256 = hashlib.sha256(
        (ROOT / "security/evidence.json").read_bytes()
    ).hexdigest()
    return {
        "PYTHON_VERSION": python_version,
        "PYTHON_IMAGE": str(python["image"]),
        "UV_VERSION": uv_version,
        "UV_SHA256": uv_sha256,
        "OPENSSL_DEBIAN_VERSION": str(openssl["debianVersion"]),
        "SECURITY_EVIDENCE_SHA256": evidence_sha256,
        "BASE_REVISION": revision,
        "RUNTIME_VERSION": f"{python_version}-r{revision}",
        "BUILDER_VERSION": f"{python_version}-uv{uv_version}-r{revision}",
        "RELEASE_TAG": f"python-{python_version}-r{revision}",
        "RUNTIME_TAG": f"{python_version}-r{revision}",
        "BUILDER_TAG": f"{python_version}-uv{uv_version}-r{revision}",
        "CI_KIT_REVISION": str(ci_kit["revision"]),
        "COSIGN_IMAGE": str(cosign["image"]),
        "COSIGN_PUBLIC_KEY_SHA256": str(cosign["publicKeySha256"]),
        "GRYPE_IMAGE": str(grype["image"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "format",
        choices=("json", "shell", "release-tag", "runtime-tag", "builder-tag"),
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
    elif args.format == "release-tag":
        print(resolved["RELEASE_TAG"])
    elif args.format == "runtime-tag":
        print(resolved["RUNTIME_TAG"])
    else:
        print(resolved["BUILDER_TAG"])


if __name__ == "__main__":
    main()
