#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "security/attestation-target.json"
EXACT_IMAGE = re.compile(
    r"^(?P<repository>[a-z0-9][a-z0-9.:/_-]*)@"
    r"(?P<digest>sha256:[0-9a-f]{64})$"
)
IMMUTABLE_TAG = re.compile(
    r"^(?P<repository>[a-z0-9][a-z0-9.:/_-]*):"
    r"(?P<tag>[0-9]+\.[0-9]+\.[0-9]+-r[1-9][0-9]*)$"
)
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def load() -> dict[str, object]:
    document = json.loads(TARGET.read_text(encoding="utf-8"))
    if set(document) != {
        "schemaVersion",
        "image",
        "tag",
        "predicate",
        "predicateSha256",
    }:
        raise SystemExit("attestation target has unsupported or missing fields")
    if document["schemaVersion"] != 1:
        raise SystemExit("attestation target schemaVersion must be 1")
    image = str(document["image"])
    tag = str(document["tag"])
    image_match = EXACT_IMAGE.fullmatch(image)
    tag_match = IMMUTABLE_TAG.fullmatch(tag)
    if image_match is None:
        raise SystemExit("attestation target image must be digest-pinned")
    if tag_match is None:
        raise SystemExit("attestation target tag must be immutable")
    repository = "gitea.misaka.ai/inator3000/python-runtime"
    if (
        image_match.group("repository") != repository
        or tag_match.group("repository") != repository
    ):
        raise SystemExit("attestation target must use the trusted runtime repository")
    predicate = str(document["predicate"])
    if predicate != "security/openvex.json":
        raise SystemExit("attestation target predicate path is not trusted")
    expected_hash = str(document["predicateSha256"])
    if not SHA256.fullmatch(expected_hash):
        raise SystemExit("attestation target predicate digest is invalid")
    actual_hash = hashlib.sha256((ROOT / predicate).read_bytes()).hexdigest()
    if actual_hash != expected_hash:
        raise SystemExit("attestation target predicate digest does not match")
    return document


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("format", choices=("json", "shell"))
    arguments = parser.parse_args()
    document = load()
    if arguments.format == "json":
        print(json.dumps(document, sort_keys=True))
        return
    values = {
        "ATTESTATION_IMAGE": str(document["image"]),
        "ATTESTATION_TAG": str(document["tag"]),
        "ATTESTATION_PREDICATE": str(document["predicate"]),
        "ATTESTATION_PREDICATE_SHA256": str(document["predicateSha256"]),
    }
    for key, value in values.items():
        if not re.fullmatch(r"[A-Za-z0-9_./:@+-]+", value):
            raise SystemExit(f"{key} contains unsafe shell characters")
        print(f"{key}={value}")


if __name__ == "__main__":
    main()
