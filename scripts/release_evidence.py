#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

COMMIT = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"^refs/tags/(?:python|node|signer)-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
REPOSITORY = "inator3000/runtime-images"
MAX_INPUT_BYTES = 2 * 1024 * 1024


class EvidenceError(ValueError):
    """Release runner or authority evidence is malformed or inconsistent."""


def canonical_json(document: Any) -> bytes:
    return (
        json.dumps(
            document,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def _read_regular(path: Path, name: str) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise EvidenceError(f"{name} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise EvidenceError(f"{name} is not a single-link regular file")
        if not 1 <= before.st_size <= MAX_INPUT_BYTES:
            raise EvidenceError(f"{name} size is invalid")
        chunks: list[bytes] = []
        size = 0
        while chunk := os.read(descriptor, 1024 * 1024):
            chunks.append(chunk)
            size += len(chunk)
            if size > MAX_INPUT_BYTES:
                raise EvidenceError(f"{name} exceeds its size limit")
        after = os.fstat(descriptor)
        identity = lambda value: (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_nlink,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )
        if identity(before) != identity(after) or size != before.st_size:
            raise EvidenceError(f"{name} changed while being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _strict_json(payload: bytes, name: str) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise EvidenceError(f"{name} has a duplicate JSON field")
            result[key] = value
        return result

    try:
        document = json.loads(
            payload,
            object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(
                EvidenceError(f"{name} has a non-finite number: {value}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{name} is invalid JSON") from exc
    if not isinstance(document, dict):
        raise EvidenceError(f"{name} must be a JSON object")
    return document


def build_evidence(
    *,
    runner: Path,
    authority: list[Path],
    repository: str,
    ref: str,
    revision: str,
) -> bytes:
    if (
        repository != REPOSITORY
        or not REF.fullmatch(ref)
        or not COMMIT.fullmatch(revision)
    ):
        raise EvidenceError("release evidence identity is invalid")
    if not authority:
        raise EvidenceError("at least one authority receipt is required")
    runner_payload = _read_regular(runner, "runner evidence")
    try:
        runner_text = runner_payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvidenceError("runner evidence is not UTF-8") from exc
    if "\x00" in runner_text:
        raise EvidenceError("runner evidence contains a NUL byte")

    receipts: list[dict[str, Any]] = []
    names: set[str] = set()
    for path in authority:
        if path.name in names or not re.fullmatch(
            r"[a-z0-9-]+-authority-[a-z0-9-]+\.json", path.name
        ):
            raise EvidenceError("authority receipt name is invalid or duplicated")
        names.add(path.name)
        payload = _read_regular(path, f"authority receipt {path.name}")
        document = _strict_json(payload, f"authority receipt {path.name}")
        if payload != canonical_json(document):
            raise EvidenceError(
                f"authority receipt is not recoverable canonical JSON: {path.name}"
            )
        if (
            document.get("schema") != 1
            or document.get("repository") != repository
            or document.get("revision") != revision
        ):
            raise EvidenceError(f"authority receipt identity is invalid: {path.name}")
        receipts.append(
            {
                "document": document,
                "name": path.name,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    receipts.sort(key=lambda item: str(item["name"]))
    return canonical_json(
        {
            "authorityReceipts": receipts,
            "ref": ref,
            "repository": repository,
            "revision": revision,
            "runnerEvidence": {
                "sha256": hashlib.sha256(runner_payload).hexdigest(),
                "text": runner_text,
            },
            "schema": 1,
        }
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--authority", required=True, action="append", type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("release evidence output already exists")
    try:
        payload = build_evidence(
            runner=args.runner,
            authority=args.authority,
            repository=args.repository,
            ref=args.ref,
            revision=args.revision,
        )
        descriptor = os.open(
            args.output,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
            0o444,
        )
        try:
            remaining = memoryview(payload)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise EvidenceError("release evidence write made no progress")
                remaining = remaining[written:]
            os.fsync(descriptor)
        except BaseException:
            os.close(descriptor)
            args.output.unlink(missing_ok=True)
            raise
        else:
            os.close(descriptor)
        print("sha256:" + hashlib.sha256(payload).hexdigest())
    except (EvidenceError, OSError) as exc:
        raise SystemExit(f"release-evidence: {exc}") from exc


if __name__ == "__main__":
    main()
