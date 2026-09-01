from __future__ import annotations

import copy
import hashlib
import unittest
from typing import Any

from scripts.verify_release_tag_authority import (
    TagAuthorityError,
    canonical_json,
    evaluate,
)

REVISION = "a" * 40
TAG = "signer-3.14.6-r2"
POLICY = [
    {
        "namePattern": "node-*",
        "whitelistTeams": [],
        "whitelistUsernames": ["asuka"],
    },
    {
        "namePattern": "python-*",
        "whitelistTeams": [],
        "whitelistUsernames": ["asuka"],
    },
    {
        "namePattern": "signer-*",
        "whitelistTeams": [],
        "whitelistUsernames": ["asuka"],
    },
]


class FakeFetcher:
    def __init__(self) -> None:
        self.tag: dict[str, Any] = {
            "commit": {"sha": REVISION},
            "id": "b" * 40,
            "name": TAG,
        }
        self.protections: list[dict[str, Any]] = [
            {
                "created_at": "2026-08-28T00:00:00Z",
                "id": index,
                "name_pattern": rule["namePattern"],
                "updated_at": "2026-08-29T00:00:00.123456Z",
                "whitelist_teams": rule["whitelistTeams"],
                "whitelist_usernames": rule["whitelistUsernames"],
            }
            for index, rule in enumerate(POLICY, start=5)
        ]
        self.tag_reads = 0
        self.protection_reads = 0
        self.protection_header: str | None = None

    def get(self, path: str) -> tuple[Any, str, str | None]:
        if path.endswith("/tag_protections"):
            self.protection_reads += 1
            document: Any = copy.deepcopy(self.protections)
            total = self.protection_header
        elif "/tags/" in path:
            self.tag_reads += 1
            document = copy.deepcopy(self.tag)
            total = None
        else:
            raise AssertionError(path)
        return document, hashlib.sha256(canonical_json(document)).hexdigest(), total


class ReleaseTagAuthorityTests(unittest.TestCase):
    def test_accepts_the_live_exact_tag_and_family_protection(self) -> None:
        receipt = evaluate(
            FakeFetcher(),
            tag=TAG,
            revision=REVISION,
            required_pattern="signer-*",
            policy=POLICY,
        )
        self.assertEqual(receipt["tag"], TAG)
        self.assertEqual(receipt["revision"], REVISION)
        self.assertEqual(receipt["protection_id"], 7)

    def test_rejects_an_unprotected_or_ambiguous_tag(self) -> None:
        for protections in (
            [],
            [
                *FakeFetcher().protections,
                {
                    "created_at": "2026-08-28T00:00:00Z",
                    "id": 99,
                    "name_pattern": "*",
                    "updated_at": "2026-08-29T00:00:00Z",
                    "whitelist_teams": [],
                    "whitelist_usernames": ["attacker"],
                },
            ],
        ):
            with self.subTest(protections=protections):
                fetcher = FakeFetcher()
                fetcher.protections = protections
                with self.assertRaises(TagAuthorityError):
                    evaluate(
                        fetcher,
                        tag=TAG,
                        revision=REVISION,
                        required_pattern="signer-*",
                        policy=POLICY,
                    )

    def test_rejects_a_tag_that_moves_during_verification(self) -> None:
        class MovingFetcher(FakeFetcher):
            def get(self, path: str) -> tuple[Any, str, str | None]:
                if "/tags/" in path and self.tag_reads == 1:
                    self.tag["commit"]["sha"] = "c" * 40
                return super().get(path)

        with self.assertRaisesRegex(TagAuthorityError, "changed"):
            evaluate(
                MovingFetcher(),
                tag=TAG,
                revision=REVISION,
                required_pattern="signer-*",
                policy=POLICY,
            )

    def test_rejects_protection_that_changes_during_verification(self) -> None:
        class MovingProtectionFetcher(FakeFetcher):
            def get(self, path: str) -> tuple[Any, str, str | None]:
                if path.endswith("/tag_protections") and self.protection_reads == 1:
                    self.protections[2]["id"] = 99
                return super().get(path)

        with self.assertRaisesRegex(TagAuthorityError, "changed"):
            evaluate(
                MovingProtectionFetcher(),
                tag=TAG,
                revision=REVISION,
                required_pattern="signer-*",
                policy=POLICY,
            )

    def test_rejects_a_truncated_protection_inventory(self) -> None:
        fetcher = FakeFetcher()
        fetcher.protections.pop()
        with self.assertRaisesRegex(TagAuthorityError, "inventory"):
            evaluate(
                fetcher,
                tag=TAG,
                revision=REVISION,
                required_pattern="signer-*",
                policy=POLICY,
            )

    def test_rejects_an_unexpected_pagination_header(self) -> None:
        fetcher = FakeFetcher()
        fetcher.protection_header = "3"
        with self.assertRaisesRegex(TagAuthorityError, "inventory"):
            evaluate(
                fetcher,
                tag=TAG,
                revision=REVISION,
                required_pattern="signer-*",
                policy=POLICY,
            )

    def test_rejects_duplicate_rule_identifiers_or_patterns(self) -> None:
        for field in ("id", "name_pattern"):
            with self.subTest(field=field):
                fetcher = FakeFetcher()
                fetcher.protections[1][field] = fetcher.protections[0][field]
                with self.assertRaisesRegex(TagAuthorityError, "ambiguous"):
                    evaluate(
                        fetcher,
                        tag=TAG,
                        revision=REVISION,
                        required_pattern="signer-*",
                        policy=POLICY,
                    )

    def test_rejects_an_unreviewed_rule_field(self) -> None:
        fetcher = FakeFetcher()
        fetcher.protections[0]["bypass"] = True
        with self.assertRaisesRegex(TagAuthorityError, "response is invalid"):
            evaluate(
                fetcher,
                tag=TAG,
                revision=REVISION,
                required_pattern="signer-*",
                policy=POLICY,
            )

    def test_rejects_invalid_or_reversed_rule_timestamps(self) -> None:
        for created, updated in (
            ("not-a-time", "2026-08-29T00:00:00Z"),
            ("2026-08-30T00:00:00Z", "2026-08-29T00:00:00Z"),
            ("2026-08-28T00:00:00+00:00", "2026-08-29T00:00:00Z"),
        ):
            with self.subTest(created=created, updated=updated):
                fetcher = FakeFetcher()
                fetcher.protections[0]["created_at"] = created
                fetcher.protections[0]["updated_at"] = updated
                with self.assertRaisesRegex(TagAuthorityError, "timestamp|created_at"):
                    evaluate(
                        fetcher,
                        tag=TAG,
                        revision=REVISION,
                        required_pattern="signer-*",
                        policy=POLICY,
                    )

    def test_rejects_the_wrong_family_policy(self) -> None:
        with self.assertRaisesRegex(TagAuthorityError, "input"):
            evaluate(
                FakeFetcher(),
                tag=TAG,
                revision=REVISION,
                required_pattern="python-*",
                policy=POLICY,
            )


if __name__ == "__main__":
    unittest.main()
