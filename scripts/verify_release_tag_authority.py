#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

HOST = "gitea.misaka.ai"
REPOSITORY = "inator3000/runtime-images"
MAX_RESPONSE_BYTES = 1024 * 1024
COMMIT = re.compile(r"^[0-9a-f]{40}$")
TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ALLOWED_PATTERNS = {"python-*", "node-*", "signer-*"}
RFC3339_UTC = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?Z$"
)


class TagAuthorityError(RuntimeError):
    """The live release tag or its protection policy is not exact."""


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def strict_json(payload: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    try:
        return json.loads(
            payload,
            object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON number: {value}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise TagAuthorityError("Gitea returned invalid JSON") from exc


def load_document(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise TagAuthorityError("reviewed tag protection policy is not a regular file")
    payload = path.read_bytes()
    if not 1 <= len(payload) <= MAX_RESPONSE_BYTES:
        raise TagAuthorityError("reviewed tag protection policy size is invalid")
    return strict_json(payload)


class Fetcher(Protocol):
    def get(self, path: str) -> tuple[Any, str, str | None]: ...


def _normalize_rule(rule: Any) -> dict[str, Any]:
    if not isinstance(rule, dict) or set(rule) != {
        "created_at",
        "id",
        "name_pattern",
        "updated_at",
        "whitelist_teams",
        "whitelist_usernames",
    }:
        raise TagAuthorityError("tag protection response is invalid")
    identifier = rule.get("id")
    users = rule.get("whitelist_usernames")
    teams = rule.get("whitelist_teams")
    created = _timestamp(rule.get("created_at"), name="created_at")
    updated = _timestamp(rule.get("updated_at"), name="updated_at")
    if (
        isinstance(identifier, bool)
        or not isinstance(identifier, int)
        or identifier < 1
        or not isinstance(rule.get("name_pattern"), str)
        or not rule["name_pattern"]
        or not isinstance(users, list)
        or not isinstance(teams, list)
        or any(not isinstance(value, str) or not value for value in users + teams)
        or len(users) != len(set(users))
        or len(teams) != len(set(teams))
    ):
        raise TagAuthorityError("tag protection rule is invalid")
    if updated < created:
        raise TagAuthorityError("tag protection timestamps are invalid")
    return {
        "createdAt": rule["created_at"],
        "id": identifier,
        "namePattern": rule["name_pattern"],
        "updatedAt": rule["updated_at"],
        "whitelistTeams": sorted(teams),
        "whitelistUsernames": sorted(users),
    }


def _timestamp(value: Any, *, name: str) -> datetime:
    if not isinstance(value, str) or not RFC3339_UTC.fullmatch(value):
        raise TagAuthorityError(f"tag protection {name} is invalid")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TagAuthorityError(f"tag protection {name} is invalid") from exc
    if parsed.tzinfo != UTC:
        raise TagAuthorityError(f"tag protection {name} is invalid")
    return parsed


def load_policy(document: Any) -> list[dict[str, Any]]:
    policy = document
    if (
        not isinstance(policy, dict)
        or set(policy) != {"repository", "rules", "schemaVersion"}
        or policy.get("schemaVersion") != 1
        or policy.get("repository") != REPOSITORY
        or not isinstance(policy.get("rules"), list)
        or len(policy["rules"]) != len(ALLOWED_PATTERNS)
    ):
        raise TagAuthorityError("reviewed tag protection policy is invalid")
    result: list[dict[str, Any]] = []
    for rule in policy["rules"]:
        if not isinstance(rule, dict) or set(rule) != {
            "namePattern",
            "whitelistTeams",
            "whitelistUsernames",
        }:
            raise TagAuthorityError("reviewed tag protection rule is invalid")
        pattern = rule["namePattern"]
        teams = rule["whitelistTeams"]
        users = rule["whitelistUsernames"]
        if (
            pattern not in ALLOWED_PATTERNS
            or not isinstance(teams, list)
            or not isinstance(users, list)
            or any(not isinstance(value, str) or not value for value in teams + users)
            or len(teams) != len(set(teams))
            or len(users) != len(set(users))
        ):
            raise TagAuthorityError("reviewed tag protection rule is invalid")
        result.append(
            {
                "namePattern": pattern,
                "whitelistTeams": sorted(teams),
                "whitelistUsernames": sorted(users),
            }
        )
    result.sort(key=lambda rule: rule["namePattern"])
    if [rule["namePattern"] for rule in result] != sorted(ALLOWED_PATTERNS):
        raise TagAuthorityError("reviewed tag protection patterns are incomplete")
    return result


def evaluate(
    fetcher: Fetcher,
    *,
    tag: str,
    revision: str,
    required_pattern: str,
    policy: list[dict[str, Any]],
) -> dict[str, Any]:
    if (
        not TAG.fullmatch(tag)
        or not COMMIT.fullmatch(revision)
        or required_pattern not in ALLOWED_PATTERNS
        or not tag.startswith(required_pattern.removesuffix("*"))
    ):
        raise TagAuthorityError("release tag authority input is invalid")

    repository = "/".join(
        urllib.parse.quote(component, safe="")
        for component in REPOSITORY.split("/", maxsplit=1)
    )
    tag_path = f"/api/v1/repos/{repository}/tags/{urllib.parse.quote(tag, safe='')}"
    protection_path = f"/api/v1/repos/{repository}/tag_protections"

    tag_document, tag_digest, _ = fetcher.get(tag_path)
    protections, protections_response_digest, total_header = fetcher.get(
        protection_path
    )
    if (
        not isinstance(tag_document, dict)
        or tag_document.get("name") != tag
        or not isinstance(tag_document.get("commit"), dict)
        or tag_document["commit"].get("sha") != revision
    ):
        raise TagAuthorityError("live release tag does not resolve to the revision")
    if (
        not isinstance(protections, list)
        or len(protections) != len(policy)
        or len(protections) != len(ALLOWED_PATTERNS)
        or total_header is not None
    ):
        raise TagAuthorityError("tag protection inventory is invalid")
    normalized = [_normalize_rule(rule) for rule in protections]
    identifiers = [rule["id"] for rule in normalized]
    patterns = [rule["namePattern"] for rule in normalized]
    if (
        len(identifiers) != len(set(identifiers))
        or len(patterns) != len(set(patterns))
        or set(patterns) != ALLOWED_PATTERNS
    ):
        raise TagAuthorityError("tag protection identities are ambiguous")
    normalized.sort(key=lambda rule: rule["namePattern"])
    effective = [
        {
            "namePattern": rule["namePattern"],
            "whitelistTeams": rule["whitelistTeams"],
            "whitelistUsernames": rule["whitelistUsernames"],
        }
        for rule in normalized
    ]
    if effective != policy:
        raise TagAuthorityError("live tag protection does not match reviewed policy")
    matching = [rule for rule in normalized if rule["namePattern"] == required_pattern]
    if len(matching) != 1:
        raise TagAuthorityError("required tag protection rule is missing or ambiguous")
    protection_id = matching[0]["id"]

    final_protections, final_protections_digest, final_total_header = fetcher.get(
        protection_path
    )
    final_tag, final_tag_digest, _ = fetcher.get(tag_path)
    if (
        not isinstance(final_protections, list)
        or len(final_protections) != len(policy)
        or final_total_header is not None
    ):
        raise TagAuthorityError("tag protection changed during verification")
    final_normalized = [_normalize_rule(rule) for rule in final_protections]
    final_normalized.sort(key=lambda rule: rule["namePattern"])
    final_identifiers = [rule["id"] for rule in final_normalized]
    final_patterns = [rule["namePattern"] for rule in final_normalized]
    if (
        len(final_identifiers) != len(set(final_identifiers))
        or len(final_patterns) != len(set(final_patterns))
        or set(final_patterns) != ALLOWED_PATTERNS
        or final_protections != protections
        or final_protections_digest != protections_response_digest
        or final_normalized != normalized
    ):
        raise TagAuthorityError("tag protection changed during verification")
    if final_tag != tag_document or final_tag_digest != tag_digest:
        raise TagAuthorityError("release tag changed during verification")

    return {
        "protection_id": protection_id,
        "protection_pattern": required_pattern,
        "protection_response_sha256": protections_response_digest,
        "protection_total_count": len(normalized),
        "repository": REPOSITORY,
        "revision": revision,
        "schema": 1,
        "tag": tag,
        "tag_response_sha256": tag_digest,
    }


class HttpsFetcher:
    def __init__(self, token: str) -> None:
        if not token or any(character in token for character in "\r\n"):
            raise TagAuthorityError("Gitea release audit token is invalid")
        self._token = token
        self._tls = ssl.create_default_context()
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def get(self, path: str) -> tuple[Any, str, str | None]:
        if not path.startswith("/api/v1/") or any(
            character in path for character in "\r\n\\"
        ):
            raise TagAuthorityError("unsafe Gitea API path")
        connection = http.client.HTTPSConnection(HOST, context=self._tls, timeout=15)
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"token {self._token}",
                    "User-Agent": "inator-runtime-tag-authority/1",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise TagAuthorityError(
                    f"Gitea tag authority lookup failed closed: HTTP {response.status}"
                )
            if (
                not response.getheader("Content-Type", "")
                .lower()
                .startswith("application/json")
            ):
                raise TagAuthorityError("Gitea tag authority response is not JSON")
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            total = response.getheader("X-Total-Count")
            if not 1 <= len(payload) <= MAX_RESPONSE_BYTES or response.read(1):
                raise TagAuthorityError("Gitea tag authority response size is invalid")
        finally:
            connection.close()
        document = strict_json(payload)
        return document, hashlib.sha256(canonical_json(document)).hexdigest(), total


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--pattern", required=True, choices=sorted(ALLOWED_PATTERNS))
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("release tag authority receipt already exists")
    try:
        policy = load_policy(load_document(args.policy))
        receipt = evaluate(
            HttpsFetcher(os.environ.get("GITEA_RELEASE_AUDIT_TOKEN", "")),
            tag=args.tag,
            revision=args.revision,
            required_pattern=args.pattern,
            policy=policy,
        )
        args.output.write_bytes(canonical_json(receipt))
        args.output.chmod(0o444)
    except (OSError, TagAuthorityError) as exc:
        raise SystemExit(f"release-tag-authority: {exc}") from exc


if __name__ == "__main__":
    main()
