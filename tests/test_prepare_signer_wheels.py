from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import prepare_signer_wheels


class PrepareSignerWheelsTests(unittest.TestCase):
    def test_downloads_only_hash_verified_wheels(self) -> None:
        packages = {}
        payloads = {}
        for name in ("cryptography", "cffi", "pycparser"):
            payload = f"{name}-wheel".encode()
            payloads[name] = payload
            packages[name] = {
                "artifact": f"https://files.pythonhosted.org/packages/test/{name}-1.0.whl",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "version": "1.0.0",
            }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "wheels"

            def response(request, timeout):  # noqa: ANN001, ARG001
                name = request.full_url.rsplit("/", 1)[-1].split("-", 1)[0]
                return io.BytesIO(payloads[name])

            with (
                patch.object(prepare_signer_wheels, "load", return_value={"signer": packages}),
                patch.object(prepare_signer_wheels, "urlopen", side_effect=response),
            ):
                paths = prepare_signer_wheels.prepare(output)
            self.assertEqual(len(paths), 3)
            self.assertEqual({path.read_bytes() for path in paths}, set(payloads.values()))

    def test_rejects_digest_mismatch_without_leaving_partial_wheel(self) -> None:
        package = {
            "artifact": "https://files.pythonhosted.org/packages/test/package-1.0.whl",
            "sha256": "0" * 64,
            "version": "1.0.0",
        }
        signer = {name: package for name in ("cryptography", "cffi", "pycparser")}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "wheels"
            with (
                patch.object(prepare_signer_wheels, "load", return_value={"signer": signer}),
                patch.object(prepare_signer_wheels, "urlopen", return_value=io.BytesIO(b"bad")),
                self.assertRaisesRegex(ValueError, "digest"),
            ):
                prepare_signer_wheels.prepare(output)
            self.assertEqual(list(output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
