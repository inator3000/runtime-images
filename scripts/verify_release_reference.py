#!/usr/bin/env python3

from __future__ import annotations

import argparse
import re


REPOSITORY = re.compile(r"^[a-z0-9][a-z0-9.:/_-]*$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def verify_reference(reference: str, *, repository: str) -> str:
    if not REPOSITORY.fullmatch(repository):
        raise ValueError("trusted repository is invalid")
    prefix = f"{repository}@"
    if not reference.startswith(prefix):
        raise ValueError("release reference is outside the trusted repository")
    digest = reference.removeprefix(prefix)
    if not DIGEST.fullmatch(digest):
        raise ValueError("release reference must use repository@sha256:<digest>")
    return reference


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("reference")
    args = parser.parse_args()
    try:
        print(verify_reference(args.reference, repository=args.repository))
    except ValueError as exc:
        raise SystemExit(f"release-reference: {exc}") from exc


if __name__ == "__main__":
    main()
