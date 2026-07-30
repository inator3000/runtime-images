#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import binascii
import json
from pathlib import Path
import re
from typing import Any


STATEMENT_TYPE = "https://in-toto.io/Statement/v0.1"
PREDICATE_TYPE = "https://openvex.dev/ns"
EXACT_IMAGE = re.compile(
    r"^(?P<repository>[a-z0-9][a-z0-9.:/_-]*)@sha256:"
    r"(?P<digest>[0-9a-f]{64})$"
)
MAX_VERIFICATION_BYTES = 8 * 1024 * 1024


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def decode_json_stream(source: str) -> list[Any]:
    decoder = json.JSONDecoder(object_pairs_hook=reject_duplicate_keys)
    offset = 0
    values: list[Any] = []
    while True:
        while offset < len(source) and source[offset].isspace():
            offset += 1
        if offset == len(source):
            break
        value, offset = decoder.raw_decode(source, offset)
        values.append(value)
    return values


def require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    return value


def validate(
    verification: str,
    predicate: dict[str, Any],
    image: str,
) -> dict[str, Any]:
    image_match = EXACT_IMAGE.fullmatch(image)
    if image_match is None:
        raise ValueError("image must be an exact digest reference")
    envelopes = decode_json_stream(verification)
    if len(envelopes) != 1:
        raise ValueError("verification must contain exactly one attestation")
    envelope = require_mapping(envelopes[0], "attestation envelope")
    payload = envelope.get("payload")
    if not isinstance(payload, str) or not payload:
        raise ValueError("attestation envelope payload must be base64")
    try:
        decoded = base64.b64decode(payload, validate=True)
        statement = json.loads(
            decoded,
            object_pairs_hook=reject_duplicate_keys,
        )
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("attestation payload is invalid") from error
    statement = require_mapping(statement, "in-toto statement")
    if statement.get("_type") != STATEMENT_TYPE:
        raise ValueError("in-toto statement type is not trusted")
    if statement.get("predicateType") != PREDICATE_TYPE:
        raise ValueError("attestation predicate type is not OpenVEX")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ValueError("attestation must contain exactly one subject")
    subject = require_mapping(subjects[0], "attestation subject")
    if subject.get("name") != image_match.group("repository"):
        raise ValueError("attestation subject repository does not match")
    digest = require_mapping(subject.get("digest"), "attestation subject digest")
    if digest != {"sha256": image_match.group("digest")}:
        raise ValueError("attestation subject digest does not match")
    if statement.get("predicate") != predicate:
        raise ValueError("attested OpenVEX predicate does not match")
    return statement


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verification", type=Path, required=True)
    parser.add_argument("--predicate", type=Path, required=True)
    parser.add_argument("--image", required=True)
    arguments = parser.parse_args()
    try:
        verification_size = arguments.verification.stat().st_size
        if not 1 <= verification_size <= MAX_VERIFICATION_BYTES:
            raise ValueError("verification output exceeds the safety limit")
        verification = arguments.verification.read_text(encoding="utf-8")
        predicate = json.loads(
            arguments.predicate.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
        validate(
            verification,
            require_mapping(predicate, "OpenVEX predicate"),
            arguments.image,
        )
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(
            f"runtime-images: invalid signed attestation: {error}"
        ) from error
    print("Verified one digest-bound signed OpenVEX attestation")


if __name__ == "__main__":
    main()
