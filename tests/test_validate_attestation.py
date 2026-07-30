from __future__ import annotations

import base64
import json
import unittest

from scripts.validate_attestation import validate


IMAGE = (
    "gitea.misaka.ai/inator3000/python-runtime@sha256:"
    + ("a" * 64)
)
PREDICATE = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.test/vex",
    "author": "test",
    "timestamp": "2026-07-30T00:00:00Z",
    "version": 1,
    "statements": [],
}


def verification(
    *,
    repository: str = "gitea.misaka.ai/inator3000/python-runtime",
    digest: str = "a" * 64,
    predicate: dict[str, object] = PREDICATE,
    predicate_type: str = "https://openvex.dev/ns",
) -> str:
    statement = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [
            {
                "name": repository,
                "digest": {"sha256": digest},
            }
        ],
        "predicateType": predicate_type,
        "predicate": predicate,
    }
    payload = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()
    return json.dumps(
        {
            "payload": payload,
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{"sig": "fixture"}],
        }
    )


class ValidateAttestationTests(unittest.TestCase):
    def test_exact_signed_statement_is_accepted(self) -> None:
        statement = validate(verification(), PREDICATE, IMAGE)
        self.assertEqual(statement["predicate"], PREDICATE)

    def test_wrong_subject_digest_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "digest does not match"):
            validate(verification(digest="b" * 64), PREDICATE, IMAGE)

    def test_wrong_repository_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "repository does not match"):
            validate(
                verification(repository="gitea.misaka.ai/evil/runtime"),
                PREDICATE,
                IMAGE,
            )

    def test_wrong_predicate_type_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "not OpenVEX"):
            validate(
                verification(predicate_type="https://example.test/vex"),
                PREDICATE,
                IMAGE,
            )

    def test_altered_predicate_is_rejected(self) -> None:
        altered = {**PREDICATE, "author": "attacker"}
        with self.assertRaisesRegex(ValueError, "predicate does not match"):
            validate(verification(predicate=altered), PREDICATE, IMAGE)

    def test_multiple_attestations_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "exactly one"):
            validate(
                verification() + "\n" + verification(),
                PREDICATE,
                IMAGE,
            )

    def test_duplicate_statement_keys_are_rejected(self) -> None:
        raw = (
            '{"_type":"https://in-toto.io/Statement/v0.1",'
            '"_type":"https://in-toto.io/Statement/v0.1"}'
        )
        envelope = json.dumps(
            {"payload": base64.b64encode(raw.encode()).decode()}
        )
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            validate(envelope, PREDICATE, IMAGE)


if __name__ == "__main__":
    unittest.main()
