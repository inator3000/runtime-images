from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from scripts.release_evidence import EvidenceError, build_evidence, canonical_json

REVISION = "a" * 40
REPOSITORY = "inator3000/runtime-images"
REF = "refs/tags/signer-3.14.6-r2"


class ReleaseEvidenceTests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, list[Path]]:
        runner = root / "runner-evidence.txt"
        runner.write_text("instance_id=runner-1234\nboot_id=fixture\n")
        authority: list[Path] = []
        for name in ("branch-authority-build.json", "tag-authority-build.json"):
            path = root / name
            path.write_bytes(
                canonical_json(
                    {
                        "repository": REPOSITORY,
                        "revision": REVISION,
                        "schema": 1,
                        "type": name,
                    }
                )
            )
            authority.append(path)
        return runner, authority

    def test_embeds_recoverable_runner_and_authority_evidence_deterministically(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runner, authority = self.fixture(Path(temporary))
            first = build_evidence(
                runner=runner,
                authority=authority,
                repository=REPOSITORY,
                ref=REF,
                revision=REVISION,
            )
            second = build_evidence(
                runner=runner,
                authority=list(reversed(authority)),
                repository=REPOSITORY,
                ref=REF,
                revision=REVISION,
            )
            self.assertEqual(first, second)
            document = json.loads(first)
            self.assertEqual(document["runnerEvidence"]["text"], runner.read_text())
            self.assertEqual(
                document["runnerEvidence"]["sha256"],
                hashlib.sha256(runner.read_bytes()).hexdigest(),
            )
            self.assertEqual(len(document["authorityReceipts"]), 2)

    def test_rejects_wrong_identity_and_unsafe_authority_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runner, authority = self.fixture(root)
            authority[0].write_bytes(
                canonical_json(
                    {"repository": REPOSITORY, "revision": "b" * 40, "schema": 1}
                )
            )
            with self.assertRaisesRegex(EvidenceError, "identity"):
                build_evidence(
                    runner=runner,
                    authority=authority,
                    repository=REPOSITORY,
                    ref=REF,
                    revision=REVISION,
                )

            authority[0].unlink()
            os.symlink(authority[1], authority[0])
            with self.assertRaisesRegex(EvidenceError, "opened safely"):
                build_evidence(
                    runner=runner,
                    authority=authority,
                    repository=REPOSITORY,
                    ref=REF,
                    revision=REVISION,
                )

    def test_rejects_a_noncanonical_receipt_that_cannot_be_recovered_exactly(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runner, authority = self.fixture(Path(temporary))
            document = json.loads(authority[0].read_bytes())
            authority[0].write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(EvidenceError, "recoverable canonical"):
                build_evidence(
                    runner=runner,
                    authority=authority,
                    repository=REPOSITORY,
                    ref=REF,
                    revision=REVISION,
                )


if __name__ == "__main__":
    unittest.main()
