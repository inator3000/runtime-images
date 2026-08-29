from __future__ import annotations

import copy
import hashlib
import unittest
from typing import Any

from scripts.verify_signer_release_authority import (
    RELEASE_READY_CONTEXT,
    AuthorityError,
    canonical_json,
    evaluate,
)

REVISION = "a" * 40


class FakeFetcher:
    def __init__(self) -> None:
        self.branch: dict[str, Any] = {
            "commit": {"id": REVISION},
            "effective_branch_protection_name": "main",
            "enable_status_check": True,
            "protected": True,
            "status_check_contexts": [RELEASE_READY_CONTEXT],
            "user_can_push": False,
        }
        self.rule: dict[str, Any] = {
            "approvals_whitelist_teams": [],
            "approvals_whitelist_username": [],
            "block_admin_merge_override": True,
            "block_on_outdated_branch": True,
            "block_on_rejected_reviews": True,
            "bypass_allowlist_teams": [],
            "bypass_allowlist_usernames": [],
            "enable_approvals_whitelist": False,
            "enable_bypass_allowlist": False,
            "enable_force_push": False,
            "enable_force_push_allowlist": False,
            "enable_merge_whitelist": False,
            "enable_push": False,
            "enable_push_whitelist": False,
            "enable_status_check": True,
            "force_push_allowlist_deploy_keys": False,
            "force_push_allowlist_teams": [],
            "force_push_allowlist_usernames": [],
            "merge_whitelist_teams": [],
            "merge_whitelist_usernames": [],
            "protected_file_patterns": "",
            "push_whitelist_deploy_keys": False,
            "push_whitelist_teams": [],
            "push_whitelist_usernames": [],
            "rule_name": "main",
            "status_check_contexts": [RELEASE_READY_CONTEXT],
            "unprotected_file_patterns": "",
        }
        self.status: dict[str, Any] = {
            "sha": REVISION,
            "statuses": [
                {
                    "context": RELEASE_READY_CONTEXT,
                    "id": 7,
                    "status": "success",
                }
            ],
            "total_count": 1,
        }
        self.branch_reads = 0

    def get(self, path: str) -> tuple[Any, str, str | None]:
        if path.endswith("/branches/main"):
            self.branch_reads += 1
            document = copy.deepcopy(self.branch)
        elif path.endswith("/branch_protections/main"):
            document = copy.deepcopy(self.rule)
        elif "/status?" in path:
            document = copy.deepcopy(self.status)
        else:
            raise AssertionError(path)
        digest = hashlib.sha256(canonical_json(document)).hexdigest()
        total = "1" if "/status?" in path else None
        return document, digest, total


class ReleaseAuthorityTests(unittest.TestCase):
    def test_accepts_the_exact_green_protected_main_tip(self) -> None:
        receipt = evaluate(FakeFetcher(), revision=REVISION)
        self.assertEqual(receipt["revision"], REVISION)
        self.assertEqual(receipt["status_id"], 7)

    def test_rejects_direct_push_or_admin_bypass(self) -> None:
        for field in ("enable_push", "block_admin_merge_override"):
            with self.subTest(field=field):
                fetcher = FakeFetcher()
                fetcher.rule[field] = field == "enable_push"
                with self.assertRaisesRegex(AuthorityError, "bypass"):
                    evaluate(fetcher, revision=REVISION)

    def test_rejects_a_non_green_or_incomplete_required_status(self) -> None:
        fetcher = FakeFetcher()
        fetcher.status["statuses"][0]["status"] = "failure"
        with self.assertRaisesRegex(AuthorityError, "not green"):
            evaluate(fetcher, revision=REVISION)
        fetcher = FakeFetcher()
        fetcher.status["total_count"] = 2
        with self.assertRaisesRegex(AuthorityError, "incomplete"):
            evaluate(fetcher, revision=REVISION)

    def test_rejects_main_advancing_during_the_snapshot(self) -> None:
        class AdvancingFetcher(FakeFetcher):
            def get(self, path: str) -> tuple[Any, str, str | None]:
                if path.endswith("/branches/main") and self.branch_reads == 1:
                    self.branch["commit"]["id"] = "b" * 40
                return super().get(path)

        with self.assertRaisesRegex(AuthorityError, "advanced"):
            evaluate(AdvancingFetcher(), revision=REVISION)


if __name__ == "__main__":
    unittest.main()
