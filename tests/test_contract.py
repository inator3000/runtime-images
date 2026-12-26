from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

from scripts.manifest import load, values

ROOT = Path(__file__).resolve().parents[1]


class RuntimeImageContractTests(unittest.TestCase):
    def test_signer_source_refetch_never_uses_the_registry_password(self) -> None:
        # The tag refetch authenticates with the read-only audit token; the
        # package registry password must never become a git source credential.
        workflow = (ROOT / ".gitea/workflows/signer-release.yml").read_text()
        source_passwords = {
            line.strip()
            for line in workflow.splitlines()
            if line.strip().startswith("SOURCE_PASSWORD:")
        }
        self.assertEqual(
            source_passwords,
            {"SOURCE_PASSWORD: ${{ secrets.RELEASE_AUTHORITY_AUDIT_TOKEN }}"},
        )

    def test_dockerfile_defaults_build_what_the_manifest_describes(self) -> None:
        # A plain `docker build` (no --build-arg) must produce the images the
        # manifest names, so every ARG default the manifest also defines agrees.
        resolved = values(load())
        dockerfile = (ROOT / "Dockerfile").read_text()
        defaults = dict(
            re.findall(r"^ARG ([A-Z0-9_]+)=(.*)$", dockerfile, flags=re.MULTILINE)
        )
        shared = sorted(set(defaults) & set(resolved))
        self.assertIn("PYTHON_IMAGE", shared)
        self.assertIn("RUNTIME_VERSION", shared)
        for name in shared:
            with self.subTest(name=name):
                self.assertEqual(defaults[name], resolved[name])
        for name in (
            "NPM_SHA256",
            "NPM_OVERRIDE_TAR_SHA256",
            "NPM_OVERRIDE_IP_ADDRESS_SHA256",
            "NPM_OVERRIDE_BRACE_EXPANSION_SHA256",
            "NPM_OVERRIDE_UNDICI_SHA256",
            "NPM_OVERRIDE_HTTP_CACHE_SEMANTICS_SHA256",
        ):
            with self.subTest(name=name):
                self.assertIn(resolved[name], dockerfile)

    def test_release_tags_name_the_images_they_publish(self) -> None:
        # ci-kit's trust policy pairs each image tag with its release tag, and
        # the signer tag names the Python base it is built on.
        resolved = values(load())
        self.assertEqual(resolved["RELEASE_TAG"], f"python-{resolved['RUNTIME_VERSION']}")
        self.assertEqual(resolved["PYTHON_RELEASE_TAG"], resolved["RELEASE_TAG"])
        self.assertTrue(
            resolved["RUNTIME_VERSION"].startswith(resolved["PYTHON_VERSION"] + "-r")
        )
        self.assertEqual(
            resolved["BUILDER_VERSION"],
            f"{resolved['PYTHON_VERSION']}-uv{resolved['UV_VERSION']}-"
            + resolved["RUNTIME_VERSION"].rsplit("-", 1)[1],
        )
        self.assertEqual(
            resolved["NODE_RELEASE_TAG"], f"node-{resolved['NODE_RUNTIME_TAG']}"
        )
        self.assertEqual(
            resolved["PYTHON_NODE_RUNTIME_TAG"],
            f"python{resolved['RUNTIME_VERSION']}-node{resolved['NODE_RUNTIME_TAG']}",
        )
        self.assertEqual(
            resolved["SIGNER_RELEASE_TAG"],
            f"signer-{resolved['PYTHON_VERSION']}-r{resolved['SIGNER_REVISION']}",
        )
        self.assertEqual(
            resolved["COSIGN_PUBLIC_KEY_SHA256"],
            hashlib.sha256((ROOT / "security/cosign.pub").read_bytes()).hexdigest(),
        )

    def test_pull_request_scans_use_the_publish_ci_kit_revision(self) -> None:
        # The publish job checks out ci-kit at ciKit.revision; the pull request
        # scans must run the same scanner logic or a PR passes a gate the
        # release then fails (or the reverse).
        revision = json.loads((ROOT / "versions.json").read_text())["ciKit"][
            "revision"
        ]
        workflow = (ROOT / ".gitea/workflows/publish.yml").read_text()
        pins = set(re.findall(r"/inator3000/ci-kit/actions/[a-z-]+@([0-9a-f]+)", workflow))
        self.assertEqual(pins, {revision})

    def test_a_malformed_ci_kit_uv_pin_is_refused(self) -> None:
        # The release runner downloads ciKit.uv and checks it by this digest;
        # anything short of an exact version and full digest must not load.
        import tempfile
        from unittest import mock

        import scripts.manifest as manifest

        document = json.loads((ROOT / "versions.json").read_text())
        for broken in (
            None,
            {"version": "0.13.6"},
            {"version": "0.13", "sha256": "f" * 64},
            {"version": "0.13.6", "sha256": "F" * 64},
            {"version": "0.13.6", "sha256": "f" * 64, "url": "https://x"},
        ):
            with self.subTest(uv=broken), tempfile.TemporaryDirectory() as raw:
                changed = json.loads(json.dumps(document))
                if broken is None:
                    del changed["ciKit"]["uv"]
                else:
                    changed["ciKit"]["uv"] = broken
                path = Path(raw) / "versions.json"
                path.write_text(json.dumps(changed), encoding="utf-8")
                with mock.patch.object(manifest, "MANIFEST", path):
                    with self.assertRaisesRegex(SystemExit, "ciKit.uv"):
                        manifest.load()

    def test_node_evidence_matches_the_manifest(self) -> None:
        evidence = json.loads((ROOT / "security/node-evidence.json").read_text())
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertEqual(evidence["schemaVersion"], 2)
        self.assertEqual(evidence["node"]["version"], manifest["node"]["version"])
        self.assertEqual(
            evidence["node"]["upstreamImage"],
            manifest["node"]["image"],
        )
        self.assertEqual(
            evidence["node"]["embeddedOpenSslVersion"],
            manifest["node"]["opensslVersion"],
        )
        self.assertEqual(
            evidence["node"]["caBundle"],
            {
                "sourceImage": manifest["python"]["image"],
                "sha256": manifest["node"]["caBundleSha256"],
            },
        )
        self.assertEqual(
            evidence["npm"]["upstreamVersion"],
            manifest["node"]["upstreamNpmVersion"],
        )
        self.assertEqual(
            evidence["npm"]["builder"],
            manifest["node"]["builder"],
        )
        self.assertTrue(evidence["npm"]["builderOnly"])
        self.assertEqual(evidence["runtime"]["uid"], 10001)
        self.assertEqual(evidence["runtime"]["gid"], 10001)
        self.assertEqual(
            set(evidence["runtime"]["packageManagersRemoved"]),
            {"corepack", "npm", "npx", "yarn", "yarnpkg"},
        )

    def test_security_evidence_describes_the_unpatched_upstream_python(self) -> None:
        # Python 3.14.10 already contains every fix this repository used to
        # backport, so the runtime ships upstream CPython unmodified and its
        # embedded evidence must say so: the exact upstream image and no
        # backports. A future backport adds its patch, evidence entry and
        # OpenVEX statement together.
        evidence = json.loads((ROOT / "security/evidence.json").read_text())
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertEqual(evidence["schemaVersion"], 1)
        self.assertEqual(
            evidence["python"],
            {
                "version": manifest["python"]["version"],
                "upstreamImage": manifest["python"]["image"],
            },
        )
        self.assertEqual(evidence["uv"]["version"], manifest["uv"]["version"])
        self.assertEqual(
            evidence["uv"]["artifactSha256"],
            manifest["uv"]["sha256"],
        )
        self.assertEqual(evidence["backports"], [])


if __name__ == "__main__":
    unittest.main()
