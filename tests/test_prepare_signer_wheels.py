from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

from scripts import prepare_signer_wheels


class PrepareSignerWheelsTests(unittest.TestCase):
    def test_authenticates_only_the_private_inator_package_registry(self) -> None:
        private_url = (
            "https://gitea.misaka.ai/api/packages/inator3000/pypi/files/"
            "inator-agent-kit/0.2.0/inator_agent_kit-0.2.0-py3-none-any.whl"
        )
        with patch.dict(
            "os.environ",
            {
                "GITEA_PACKAGE_USER": "release-reader",
                "GITEA_PACKAGE_PASSWORD": "secret-token",
            },
            clear=True,
        ):
            private = prepare_signer_wheels._request(private_url)
            public = prepare_signer_wheels._request(
                "https://files.pythonhosted.org/packages/test/package.whl"
            )
        self.assertTrue(private.get_header("Authorization", "").startswith("Basic "))
        self.assertIsNone(public.get_header("Authorization"))

    def test_requires_credentials_for_private_agent_kit_wheel(self) -> None:
        with (
            patch.dict("os.environ", {}, clear=True),
            self.assertRaisesRegex(ValueError, "credentials"),
        ):
            prepare_signer_wheels._request(
                "https://gitea.misaka.ai/api/packages/inator3000/pypi/files/"
                "inator-agent-kit/0.2.0/inator_agent_kit-0.2.0-py3-none-any.whl"
            )

    def test_private_credentials_cannot_follow_redirects(self) -> None:
        request = Request(
            "https://gitea.misaka.ai/api/packages/inator3000/pypi/files/package.whl",
            headers={"Authorization": "Basic secret"},
        )
        with self.assertRaisesRegex(ValueError, "redirects are forbidden"):
            prepare_signer_wheels._RejectRedirects().redirect_request(
                request,
                object(),
                302,
                "Found",
                Message(),
                "http://attacker.invalid/stolen",
            )

    def test_downloads_only_hash_verified_wheels(self) -> None:
        packages = {}
        payloads = {}
        filenames = {
            "agentKit": "inator_agent_kit-0.2.0-py3-none-any.whl",
            "cryptography": "cryptography-50.0.1-cp311-abi3-manylinux.whl",
            "cffi": "cffi-2.1.1-cp314-cp314-manylinux.whl",
            "pycparser": "pycparser-3.0-py3-none-any.whl",
        }
        for name, filename in filenames.items():
            payload = f"{name}-wheel".encode()
            artifact = f"https://packages.example.test/{filename}"
            payloads[artifact] = payload
            packages[name] = {
                "artifact": artifact,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "version": "1.0.0",
            }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "wheels"

            def response(request: Request):
                return io.BytesIO(payloads[request.full_url])

            with (
                patch.object(
                    prepare_signer_wheels, "load", return_value={"signer": packages}
                ),
                patch.object(prepare_signer_wheels, "_open", side_effect=response),
            ):
                paths = prepare_signer_wheels.prepare(output)
            self.assertEqual(len(paths), 4)
            self.assertEqual(
                {path.read_bytes() for path in paths}, set(payloads.values())
            )

    def test_rejects_digest_mismatch_without_leaving_partial_wheel(self) -> None:
        package = {
            "artifact": "https://files.pythonhosted.org/packages/test/package-1.0.whl",
            "sha256": "0" * 64,
            "version": "1.0.0",
        }
        signer = {
            name: package for name in ("agentKit", "cryptography", "cffi", "pycparser")
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "wheels"
            with (
                patch.object(
                    prepare_signer_wheels, "load", return_value={"signer": signer}
                ),
                patch.object(
                    prepare_signer_wheels, "_open", return_value=io.BytesIO(b"bad")
                ),
                self.assertRaisesRegex(ValueError, "digest"),
            ):
                prepare_signer_wheels.prepare(output)
            self.assertEqual(list(output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
