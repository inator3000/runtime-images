from __future__ import annotations

import unittest

from scripts.verify_release_reference import verify_reference


REPOSITORY = "gitea.misaka.ai/inator3000/signer-runtime"
DIGEST = "sha256:" + "a" * 64


class VerifyReleaseReferenceTests(unittest.TestCase):
    def test_accepts_only_the_exact_digest_in_the_trusted_repository(self) -> None:
        reference = f"{REPOSITORY}@{DIGEST}"
        self.assertEqual(
            verify_reference(reference, repository=REPOSITORY),
            reference,
        )

    def test_rejects_tag_resolution_and_tag_plus_digest_references(self) -> None:
        for reference in (
            f"{REPOSITORY}:3.14.6-r2",
            f"{REPOSITORY}:3.14.6-r2@{DIGEST}",
            f"gitea.misaka.ai/attacker/signer-runtime@{DIGEST}",
        ):
            with self.subTest(reference=reference), self.assertRaises(ValueError):
                verify_reference(reference, repository=REPOSITORY)


if __name__ == "__main__":
    unittest.main()
