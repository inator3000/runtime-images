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
from pathlib import Path
from typing import Any, Protocol

HOST = "gitea.misaka.ai"
REPOSITORY = "inator3000/runtime-images"
RELEASE_READY_CONTEXT = (
    "Validate and publish shared runtime images / release-ready (pull_request)"
)
MAX_RESPONSE_BYTES = 1024 * 1024
COMMIT = re.compile(r"^[0-9a-f]{40}$")


class AuthorityError(RuntimeError):
    """The release does not have exact protected-branch authority."""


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
        raise AuthorityError("Gitea returned invalid JSON") from exc


class Fetcher(Protocol):
    def get(self, path: str) -> tuple[Any, str, str | None]: ...


def evaluate(
    fetcher: Fetcher, *, revision: str, context: str = RELEASE_READY_CONTEXT
) -> dict[str, Any]:
    if not COMMIT.fullmatch(revision) or context != RELEASE_READY_CONTEXT:
        raise AuthorityError("release revision or context is invalid")
    repository = (
        urllib.parse.quote("inator3000", safe="")
        + "/"
        + urllib.parse.quote("runtime-images", safe="")
    )
    branch_path = f"/api/v1/repos/{repository}/branches/main"
    initial, branch_digest, _ = fetcher.get(branch_path)
    if (
        not isinstance(initial, dict)
        or not isinstance(initial.get("commit"), dict)
        or initial["commit"].get("id") != revision
        or initial.get("protected") is not True
        or initial.get("effective_branch_protection_name") != "main"
        or initial.get("enable_status_check") is not True
        or initial.get("status_check_contexts") != [context]
        or initial.get("user_can_push") is not False
    ):
        raise AuthorityError("protected main tip or effective policy is not exact")

    rule_path = f"/api/v1/repos/{repository}/branch_protections/main"
    rule, rule_digest, _ = fetcher.get(rule_path)
    false_fields = (
        "enable_push",
        "enable_push_whitelist",
        "push_whitelist_deploy_keys",
        "enable_force_push",
        "enable_force_push_allowlist",
        "force_push_allowlist_deploy_keys",
        "enable_bypass_allowlist",
        "enable_merge_whitelist",
        "enable_approvals_whitelist",
    )
    empty_fields = (
        "push_whitelist_usernames",
        "push_whitelist_teams",
        "force_push_allowlist_usernames",
        "force_push_allowlist_teams",
        "bypass_allowlist_usernames",
        "bypass_allowlist_teams",
        "merge_whitelist_usernames",
        "merge_whitelist_teams",
        "approvals_whitelist_username",
        "approvals_whitelist_teams",
    )
    if (
        not isinstance(rule, dict)
        or rule.get("rule_name") != "main"
        or any(rule.get(field) is not False for field in false_fields)
        or any(rule.get(field) != [] for field in empty_fields)
        or rule.get("enable_status_check") is not True
        or rule.get("status_check_contexts") != [context]
        or rule.get("block_admin_merge_override") is not True
        or rule.get("block_on_outdated_branch") is not True
        or rule.get("block_on_rejected_reviews") is not True
        or rule.get("protected_file_patterns") != ""
        or rule.get("unprotected_file_patterns") != ""
    ):
        raise AuthorityError("main branch protection has a release bypass")

    status_path = (
        f"/api/v1/repos/{repository}/commits/{revision}/status?page=1&limit=100"
    )
    status, status_digest, total_header = fetcher.get(status_path)
    if (
        not isinstance(status, dict)
        or status.get("sha") != revision
        or not isinstance(status.get("statuses"), list)
    ):
        raise AuthorityError("combined commit status is invalid")
    statuses = status["statuses"]
    try:
        total = int(total_header) if total_header is not None else -1
    except ValueError as exc:
        raise AuthorityError("combined status pagination is invalid") from exc
    if (
        isinstance(status.get("total_count"), bool)
        or status.get("total_count") != len(statuses)
        or total != len(statuses)
        or not 1 <= total <= 100
    ):
        raise AuthorityError("combined status response is incomplete")
    matches = [
        item
        for item in statuses
        if isinstance(item, dict) and item.get("context") == context
    ]
    ids = [item.get("id") for item in matches]
    if (
        not matches
        or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in ids
        )
        or len(ids) != len(set(ids))
    ):
        raise AuthorityError("required status is missing or ambiguous")
    latest = max(matches, key=lambda item: int(item["id"]))
    if latest.get("status") != "success":
        raise AuthorityError("latest required status is not green")

    final_rule, final_rule_digest, _ = fetcher.get(rule_path)
    final, final_branch_digest, _ = fetcher.get(branch_path)
    if final_rule != rule or final_rule_digest != rule_digest:
        raise AuthorityError("branch protection changed during verification")
    if final != initial or final_branch_digest != branch_digest:
        raise AuthorityError("main advanced during release verification")
    return {
        "branch_response_sha256": branch_digest,
        "context": context,
        "protection_response_sha256": rule_digest,
        "repository": REPOSITORY,
        "revision": revision,
        "schema": 1,
        "status_id": latest["id"],
        "status_response_sha256": status_digest,
        "status_total_count": total,
    }


class HttpsFetcher:
    def __init__(self, token: str) -> None:
        if not token or any(character in token for character in "\r\n"):
            raise AuthorityError("Gitea release audit token is invalid")
        self._token = token
        self._tls = ssl.create_default_context()
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def get(self, path: str) -> tuple[Any, str, str | None]:
        if not path.startswith("/api/v1/") or any(
            character in path for character in "\r\n\\"
        ):
            raise AuthorityError("unsafe Gitea API path")
        connection = http.client.HTTPSConnection(HOST, context=self._tls, timeout=15)
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"token {self._token}",
                    "User-Agent": "inator-runtime-release/1",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise AuthorityError(
                    f"Gitea authority lookup failed closed: HTTP {response.status}"
                )
            if (
                not response.getheader("Content-Type", "")
                .lower()
                .startswith("application/json")
            ):
                raise AuthorityError("Gitea authority response is not JSON")
            total = response.getheader("X-Total-Count")
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            if not 1 <= len(payload) <= MAX_RESPONSE_BYTES or response.read(1):
                raise AuthorityError("Gitea authority response size is invalid")
        finally:
            connection.close()
        document = strict_json(payload)
        return document, hashlib.sha256(canonical_json(document)).hexdigest(), total


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("release authority receipt already exists")
    try:
        receipt = evaluate(
            HttpsFetcher(os.environ.get("GITEA_RELEASE_AUDIT_TOKEN", "")),
            revision=args.revision,
        )
        args.output.write_bytes(canonical_json(receipt))
        args.output.chmod(0o444)
    except (AuthorityError, OSError) as exc:
        raise SystemExit(f"signer-release-authority: {exc}") from exc


if __name__ == "__main__":
    main()
