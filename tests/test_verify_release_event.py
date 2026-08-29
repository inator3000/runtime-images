from __future__ import annotations

import unittest

from scripts.verify_release_event import ReleaseEventError, verify_event

REVISION = "a" * 40


class ReleaseEventTests(unittest.TestCase):
    def test_accepts_only_an_allowed_protected_tag_push(self) -> None:
        tag = verify_event(
            event="push",
            repository="inator3000/runtime-images",
            ref="refs/tags/signer-3.14.6-r2",
            revision=REVISION,
            protected="true",
            families={"signer"},
        )
        self.assertEqual(tag, "signer-3.14.6-r2")

    def test_rejects_dispatch_unprotected_or_wrong_repository(self) -> None:
        for field, value in (
            ("event", "workflow_dispatch"),
            ("protected", "false"),
            ("repository", "attacker/runtime-images"),
        ):
            with self.subTest(field=field):
                arguments = {
                    "event": "push",
                    "repository": "inator3000/runtime-images",
                    "ref": "refs/tags/python-3.14.6-r2",
                    "revision": REVISION,
                    "protected": "true",
                    "families": {"python", "node"},
                }
                arguments[field] = value
                with self.assertRaisesRegex(ReleaseEventError, "protected tag push"):
                    verify_event(**arguments)

    def test_rejects_a_branch_wrong_family_or_non_commit_revision(self) -> None:
        for ref, revision in (
            ("refs/heads/main", REVISION),
            ("refs/tags/signer-3.14.6-r2", REVISION),
            ("refs/tags/node-22.23.2-r1", "main"),
        ):
            with (
                self.subTest(ref=ref, revision=revision),
                self.assertRaises(ReleaseEventError),
            ):
                verify_event(
                    event="push",
                    repository="inator3000/runtime-images",
                    ref=ref,
                    revision=revision,
                    protected="true",
                    families={"python", "node"},
                )


if __name__ == "__main__":
    unittest.main()
