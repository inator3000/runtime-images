#!/usr/bin/env python3

from __future__ import annotations

import argparse
import re

REPOSITORY = "inator3000/runtime-images"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
TAG = re.compile(r"^(python|node|signer)-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
FAMILIES = frozenset({"python", "node", "signer"})


class ReleaseEventError(ValueError):
    """A workflow event is not an authorized protected-tag push."""


def verify_event(
    *,
    event: str,
    repository: str,
    ref: str,
    revision: str,
    protected: str,
    families: set[str],
) -> str:
    if not families or not families <= FAMILIES:
        raise ReleaseEventError("release event families are invalid")
    if (
        event != "push"
        or repository != REPOSITORY
        or protected != "true"
        or not COMMIT.fullmatch(revision)
        or not ref.startswith("refs/tags/")
    ):
        raise ReleaseEventError("release event is not a protected tag push")
    tag = ref.removeprefix("refs/tags/")
    match = TAG.fullmatch(tag)
    if match is None or match.group(1) not in families:
        raise ReleaseEventError("release tag family is not authorized")
    return tag


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--protected", required=True)
    parser.add_argument(
        "--family", action="append", required=True, choices=sorted(FAMILIES)
    )
    args = parser.parse_args()
    try:
        print(
            verify_event(
                event=args.event,
                repository=args.repository,
                ref=args.ref,
                revision=args.revision,
                protected=args.protected,
                families=set(args.family),
            )
        )
    except ReleaseEventError as exc:
        raise SystemExit(f"release-event: {exc}") from exc


if __name__ == "__main__":
    main()
