from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from scripts.manifest import load, values

ROOT = Path(__file__).resolve().parents[1]


class RuntimeImageContractTests(unittest.TestCase):
    def test_signer_source_refetch_uses_read_only_audit_authority(self) -> None:
        workflow = (ROOT / ".gitea/workflows/signer-release.yml").read_text()
        audit_source_password = (
            "SOURCE_PASSWORD: ${{ secrets.RELEASE_AUTHORITY_AUDIT_TOKEN }}"
        )
        registry_source_password = (
            "SOURCE_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}"
        )

        self.assertEqual(workflow.count("SOURCE_USER: asuka"), 2)
        self.assertEqual(workflow.count(audit_source_password), 2)
        self.assertNotIn(registry_source_password, workflow)
        self.assertEqual(
            workflow.count(
                "GITEA_PACKAGE_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}"
            ),
            2,
        )

    def test_manifest_is_exact_and_coherent(self) -> None:
        resolved = values(load())
        self.assertEqual(resolved["PYTHON_VERSION"], "3.14.8")
        self.assertEqual(resolved["UV_VERSION"], "0.12.23")
        self.assertEqual(
            resolved["UV_SHA256"],
            "565c6e2874dbeae86c02f3dea97255e878fec672659a73d4930c6b93fcab2fff",
        )
        self.assertEqual(
            resolved["OPENSSL_DEBIAN_VERSION"],
            "3.5.7-1~deb13u3",
        )
        self.assertEqual(
            resolved["DEBIAN_SECURITY_UPGRADES"],
            "perl-base=5.40.1-6+deb13u1,libc6=2.41-12+deb13u4,"
            "libc-bin=2.41-12+deb13u4,libsqlite3-0=3.46.1-7+deb13u2,"
            "gzip=1.13-1+deb13u1,libpcre2-8-0=10.46-1~deb13u3",
        )
        self.assertEqual(
            resolved["NODE_DEBIAN_SECURITY_UPGRADES"],
            "perl-base=5.36.0-7+deb12u4,libpcre2-8-0=10.42-1+deb12u2",
        )
        self.assertEqual(resolved["RUNTIME_VERSION"], "3.14.8-r6")
        self.assertEqual(resolved["BUILDER_VERSION"], "3.14.8-uv0.12.23-r6")
        self.assertEqual(resolved["RELEASE_TAG"], "python-3.14.8-r6")
        self.assertEqual(resolved["PYTHON_RELEASE_TAG"], "python-3.14.8-r6")
        self.assertEqual(resolved["NODE_VERSION"], "22.23.2")
        self.assertEqual(resolved["NODE_UPSTREAM_NPM_VERSION"], "10.9.8")
        self.assertEqual(resolved["NPM_VERSION"], "12.0.2")
        self.assertEqual(
            resolved["NPM_SHA256"],
            "5dbb86c71d07a1957f2e90734092dd6a58bdcd9ebc2d8d41ca1c6e6a21d364e1",
        )
        self.assertEqual(resolved["NPM_OVERRIDE_TAR_VERSION"], "7.5.21")
        self.assertEqual(
            resolved["NPM_OVERRIDE_TAR_SHA256"],
            "bcedf25a21daecd1a18fb5e19ab855b7d79ec8ef1da175e8ba85cfc0ed0069d1",
        )
        self.assertEqual(
            resolved["NPM_OVERRIDE_IP_ADDRESS_VERSION"],
            "10.3.1",
        )
        self.assertEqual(
            resolved["NPM_OVERRIDE_IP_ADDRESS_SHA256"],
            "ad1790063beea11a312c801df30d58e147de762f4f77787552376eb7424623e5",
        )
        self.assertEqual(
            resolved["NPM_OVERRIDE_BRACE_EXPANSION_VERSION"],
            "5.0.12",
        )
        self.assertEqual(
            resolved["NPM_OVERRIDE_BRACE_EXPANSION_SHA256"],
            "ef8448ec78f20b692f04fa6d01f39b5ab34c66404bea3429f5a39c6c9e0be8b4",
        )
        self.assertEqual(resolved["NPM_OVERRIDE_UNDICI_VERSION"], "6.28.1")
        self.assertEqual(
            resolved["NPM_OVERRIDE_UNDICI_SHA256"],
            "e18191aac9c0ff43dac7fe9b10b7041a22d07addb7b66a6e8ac14a52a5b69b74",
        )
        self.assertEqual(resolved["NPM_BUNDLED_SIGSTORE_VERSION"], "5.0.0")
        self.assertEqual(
            resolved["NPM_BUNDLED_PICOMATCH_VERSION"],
            "4.0.5",
        )
        self.assertEqual(resolved["NODE_OPENSSL_VERSION"], "3.5.7")
        self.assertEqual(
            resolved["NODE_CA_BUNDLE_SHA256"],
            "714d457d580922dbf1d0be8bd35ba236a842b50b0072ae791582a19adef772a5",
        )
        self.assertEqual(resolved["NODE_RELEASE_TAG"], "node-22.23.2-r5")
        self.assertEqual(resolved["NODE_RUNTIME_TAG"], "22.23.2-r5")
        self.assertEqual(
            resolved["NODE_BUILDER_TAG"],
            "22.23.2-npm12.0.2-r5",
        )
        self.assertEqual(
            resolved["PYTHON_NODE_RUNTIME_TAG"],
            "python3.14.8-r6-node22.23.2-r5",
        )
        self.assertRegex(
            resolved["COSIGN_IMAGE"],
            r"^gcr\.io/projectsigstore/cosign:v3\.1\.2@sha256:[0-9a-f]{64}$",
        )
        self.assertEqual(
            resolved["COSIGN_PUBLIC_KEY_SHA256"],
            hashlib.sha256((ROOT / "security/cosign.pub").read_bytes()).hexdigest(),
        )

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
        # Python 3.14.8 already contains every fix this repository used to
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
