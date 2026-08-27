from __future__ import annotations

import json
import hashlib
import runpy
import unittest
from pathlib import Path

from scripts.manifest import load, values


ROOT = Path(__file__).resolve().parents[1]


class RuntimeImageContractTests(unittest.TestCase):
    def test_manifest_is_exact_and_coherent(self) -> None:
        resolved = values(load())
        self.assertEqual(resolved["PYTHON_VERSION"], "3.14.6")
        self.assertEqual(resolved["UV_VERSION"], "0.11.32")
        self.assertEqual(
            resolved["UV_SHA256"],
            "3da76cd4e2697de30928b8a8524bd39183ac1e08cb7e72833807c022b7cba6c4",
        )
        self.assertEqual(
            resolved["OPENSSL_DEBIAN_VERSION"],
            "3.5.7-1~deb13u2",
        )
        self.assertEqual(resolved["RUNTIME_VERSION"], "3.14.6-r2")
        self.assertEqual(resolved["BUILDER_VERSION"], "3.14.6-uv0.11.32-r2")
        self.assertEqual(resolved["RELEASE_TAG"], "python-3.14.6-r2")
        self.assertEqual(resolved["PYTHON_RELEASE_TAG"], "python-3.14.6-r2")
        self.assertEqual(resolved["NODE_VERSION"], "22.23.1")
        self.assertEqual(resolved["NPM_VERSION"], "10.9.8")
        self.assertEqual(resolved["NODE_OPENSSL_VERSION"], "3.5.7")
        self.assertEqual(
            resolved["NODE_CA_BUNDLE_SHA256"],
            "714d457d580922dbf1d0be8bd35ba236a842b50b0072ae791582a19adef772a5",
        )
        self.assertEqual(resolved["NODE_RELEASE_TAG"], "node-22.23.1-r1")
        self.assertEqual(resolved["NODE_RUNTIME_TAG"], "22.23.1-r1")
        self.assertEqual(
            resolved["NODE_BUILDER_TAG"],
            "22.23.1-npm10.9.8-r1",
        )
        self.assertEqual(
            resolved["PYTHON_NODE_RUNTIME_TAG"],
            "python3.14.6-r2-node22.23.1-r1",
        )
        self.assertEqual(
            resolved["CI_KIT_REVISION"],
            "e91719b74c474576aa3aa0853061b90202b6d51e",
        )
        self.assertRegex(
            resolved["COSIGN_IMAGE"],
            r"^gcr\.io/projectsigstore/cosign:v3\.1\.2@sha256:[0-9a-f]{64}$",
        )
        self.assertEqual(
            resolved["COSIGN_PUBLIC_KEY_SHA256"],
            hashlib.sha256(
                (ROOT / "security/cosign.pub").read_bytes()
            ).hexdigest(),
        )

    def test_dockerfile_has_separate_clean_runtime_and_builder(self) -> None:
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM patched-python AS runtime", dockerfile)
        self.assertIn("FROM patched-python AS builder", dockerfile)
        patched, targets = dockerfile.split("FROM patched-python AS runtime", 1)
        runtime, builder = targets.split("FROM patched-python AS builder", 1)
        self.assertIn("python -m pip --version", runtime)
        self.assertNotIn("pip install", runtime)
        self.assertIn('USER 10001:10001', runtime)
        self.assertIn("printf 'uv==%s --hash=sha256:%s", builder)
        self.assertNotIn(":latest", dockerfile)
        self.assertRegex(dockerfile, r"python:3\.14\.6-slim@sha256:[0-9a-f]{64}")
        self.assertRegex(
            dockerfile.splitlines()[0],
            r"^# syntax=docker/dockerfile:1@sha256:[0-9a-f]{64}$",
        )
        self.assertIn("--require-hashes", builder)
        self.assertIn('ARG UV_SHA256', builder)
        self.assertIn('ARG OPENSSL_DEBIAN_VERSION=3.5.7-1~deb13u2', patched)
        for package in (
            "libssl3t64",
            "openssl",
            "openssl-provider-legacy",
        ):
            self.assertEqual(
                patched.count(f'"{package}=${{OPENSSL_DEBIAN_VERSION}}"'),
                1,
            )
        self.assertEqual(
            patched.count(
                "for package in libssl3t64 openssl openssl-provider-legacy",
            ),
            1,
        )
        self.assertIn("rm -rf /var/lib/apt/lists/*", patched)

    def test_dockerfile_has_exact_node_builder_and_nonroot_runtimes(self) -> None:
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(
            dockerfile,
            r"node:22\.23\.1-slim@sha256:[0-9a-f]{64}",
        )
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertIn(manifest["node"]["image"], dockerfile)
        self.assertIn("FROM ${NODE_IMAGE} AS node-base", dockerfile)
        self.assertIn("FROM node-base AS node-builder", dockerfile)
        self.assertIn("FROM node-base AS node-runtime", dockerfile)
        self.assertIn("FROM runtime AS python-node-runtime", dockerfile)
        node_targets = dockerfile.split("FROM ${NODE_IMAGE} AS node-base", 1)[1]
        node_base, node_targets = node_targets.split(
            "FROM node-base AS node-builder",
            1,
        )
        node_builder, node_targets = node_targets.split(
            "FROM node-base AS node-runtime",
            1,
        )
        node_runtime, hybrid = node_targets.split(
            "FROM runtime AS python-node-runtime",
            1,
        )
        self.assertIn("process.versions.openssl", node_base)
        self.assertIn("$(npm --version)", node_builder)
        self.assertIn("USER root", node_builder)
        self.assertIn("rm -f", node_runtime)
        self.assertIn("/usr/local/bin/npm", node_runtime)
        self.assertIn("USER 10001:10001", node_runtime)
        self.assertIn("/usr/local/lib/node_modules/npm", node_runtime)
        self.assertIn(
            "COPY --link=true --from=node-runtime /usr/local/bin/node",
            hybrid,
        )
        self.assertNotIn("apt-get", node_targets)
        self.assertNotIn(":latest", node_targets)
        verifier = (ROOT / "scripts/verify_node_images.sh").read_text()
        self.assertIn("process.versions.openssl", verifier)
        self.assertIn("ai.misaka.inator.security.evidence.sha256", verifier)
        self.assertIn("10001:10001", verifier)

    def test_node_evidence_matches_the_manifest(self) -> None:
        evidence = json.loads(
            (ROOT / "security/node-evidence.json").read_text()
        )
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertEqual(evidence["schemaVersion"], 1)
        self.assertEqual(evidence["node"]["version"], manifest["node"]["version"])
        self.assertEqual(
            evidence["node"]["upstreamImage"],
            manifest["node"]["image"],
        )
        self.assertEqual(
            evidence["node"]["embeddedOpenSslVersion"],
            manifest["node"]["opensslVersion"],
        )
        self.assertEqual(evidence["node"]["caBundle"], {
            "sourceImage": manifest["python"]["image"],
            "sha256": manifest["node"]["caBundleSha256"],
        })
        self.assertEqual(evidence["npm"]["version"], manifest["node"]["npmVersion"])
        self.assertTrue(evidence["npm"]["builderOnly"])
        self.assertEqual(evidence["runtime"]["uid"], 10001)
        self.assertEqual(evidence["runtime"]["gid"], 10001)
        self.assertEqual(
            set(evidence["runtime"]["packageManagersRemoved"]),
            {"corepack", "npm", "npx", "yarn", "yarnpkg"},
        )

    def test_security_evidence_and_vex_cover_exact_backports(self) -> None:
        evidence = json.loads((ROOT / "security/evidence.json").read_text())
        vex = json.loads((ROOT / "security/openvex.json").read_text())
        manifest = json.loads((ROOT / "versions.json").read_text())
        html_patch = runpy.run_path(
            ROOT / "patches/apply_cpython_html_parser_patch.py",
            run_name="contract_html_patch",
        )
        tar_patch = runpy.run_path(
            ROOT / "patches/apply_cpython_tarfile_patches.py",
            run_name="contract_tar_patch",
        )
        expected = {"CVE-2026-15308", "CVE-2026-11940", "CVE-2026-11972"}
        self.assertEqual(
            {item["vulnerability"] for item in evidence["backports"]},
            expected,
        )
        self.assertEqual(
            {item["vulnerability"]["name"] for item in vex["statements"]},
            expected,
        )
        for item in evidence["backports"]:
            self.assertRegex(item["upstreamCommit"], r"^[0-9a-f]{40}$")
            self.assertRegex(item["originalSha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(item["patchedSha256"], r"^[0-9a-f]{64}$")
        evidence_by_cve = {
            item["vulnerability"]: item for item in evidence["backports"]
        }
        self.assertEqual(
            evidence_by_cve["CVE-2026-15308"]["upstreamCommit"],
            html_patch["UPSTREAM_COMMIT"],
        )
        self.assertEqual(
            evidence_by_cve["CVE-2026-15308"]["originalSha256"],
            html_patch["ORIGINAL_SHA256"],
        )
        self.assertEqual(
            evidence_by_cve["CVE-2026-15308"]["patchedSha256"],
            html_patch["PATCHED_SHA256"],
        )
        for cve, commit in tar_patch["UPSTREAM_COMMITS"].items():
            self.assertEqual(evidence_by_cve[cve]["upstreamCommit"], commit)
            self.assertEqual(
                evidence_by_cve[cve]["originalSha256"],
                tar_patch["ORIGINAL_SHA256"],
            )
            self.assertEqual(
                evidence_by_cve[cve]["patchedSha256"],
                tar_patch["PATCHED_SHA256"],
            )
        self.assertEqual(evidence["python"], {
            "version": manifest["python"]["version"],
            "upstreamImage": manifest["python"]["image"],
        })
        self.assertEqual(evidence["uv"]["version"], manifest["uv"]["version"])
        self.assertEqual(
            evidence["uv"]["artifactSha256"],
            manifest["uv"]["sha256"],
        )
        for statement in vex["statements"]:
            self.assertEqual(statement["status"], "fixed")
            self.assertEqual(
                statement["products"],
                [{"@id": "pkg:generic/python@3.14.6"}],
            )

    def test_workflow_publishes_only_matching_immutable_release_tag(self) -> None:
        workflow = (ROOT / ".gitea/workflows/publish.yml").read_text()
        self.assertIn('tags:', workflow)
        self.assertIn('"python-*"', workflow)
        self.assertIn('"node-*"', workflow)
        self.assertNotIn("pull_request:", workflow)
        self.assertNotIn("packages: write", workflow)
        self.assertIn("concurrency:", workflow)
        self.assertIn("scripts/manifest.py python-release-tag", workflow)
        self.assertIn("scripts/publish_image.sh", workflow)
        self.assertIn("--provenance=mode=max", workflow)
        self.assertIn("--sbom=true", workflow)
        self.assertEqual(
            workflow.count(
                '--build-arg "OPENSSL_DEBIAN_VERSION=${OPENSSL_DEBIAN_VERSION}"'
            ),
            3,
        )
        self.assertIn("preflight >/dev/null", workflow)
        self.assertNotIn(":latest", workflow)
        self.assertNotRegex(workflow, r"actions/checkout@")
        self.assertIn("GIT_ASKPASS", workflow)
        self.assertIn("git merge-base --is-ancestor HEAD origin/main", workflow)
        self.assertIn("scripts/publish_attestation.sh", workflow)
        self.assertIn("scripts/verify_node_images.sh", workflow)
        self.assertEqual(workflow.count("--provenance=mode=max"), 5)
        self.assertEqual(workflow.count("--sbom=true"), 5)
        for image in (
            "gitea.misaka.ai/inator3000/node-runtime",
            "gitea.misaka.ai/inator3000/node-builder",
            "gitea.misaka.ai/inator3000/python-node-runtime",
        ):
            self.assertIn(image, workflow)
        self.assertIn("scripts/manifest.py node-release-tag", workflow)
        self.assertIn("APP_IMAGE: node-runtime:sha-", workflow)
        self.assertIn("APP_IMAGE: node-builder:sha-", workflow)
        self.assertIn("APP_IMAGE: python-node-runtime:sha-", workflow)
        self.assertIn("--new-bundle-format=false", (
            ROOT / "scripts/publish_attestation.sh"
        ).read_text())
        self.assertIn("--use-signing-config=false", (
            ROOT / "scripts/publish_attestation.sh"
        ).read_text())
        self.assertIn("--tlog-upload=false", (
            ROOT / "scripts/publish_attestation.sh"
        ).read_text())
        publisher = (ROOT / "scripts/publish_attestation.sh").read_text()
        self.assertLess(
            publisher.index("public-key"),
            publisher.index("attest -y"),
        )
        self.assertIn(
            "Cosign private key does not match the committed trust root",
            publisher,
        )
        verifier = (ROOT / "scripts/verify_images.sh").read_text()
        self.assertIn(
            "ai.misaka.inator.openssl.debian-version",
            verifier,
        )
        self.assertIn(
            "for package in libssl3t64 openssl openssl-provider-legacy",
            verifier,
        )
        self.assertIn(
            "sh \"${OPENSSL_DEBIAN_VERSION}\" '${Version}'",
            verifier,
        )

    def test_existing_release_attestation_target_is_exact(self) -> None:
        target = json.loads(
            (ROOT / "security/attestation-target.json").read_text()
        )
        self.assertEqual(
            target["image"],
            "gitea.misaka.ai/inator3000/python-runtime@"
            "sha256:3fd3cda777f8a69eb117b10216bdea80"
            "c821fcf53a57b9d718cd81d841ed2fb3",
        )
        self.assertEqual(
            target["tag"],
            "gitea.misaka.ai/inator3000/python-runtime:3.14.6-r1",
        )
        self.assertEqual(target["predicate"], "security/openvex.json")
        self.assertEqual(
            target["predicateSha256"],
            hashlib.sha256(
                (ROOT / target["predicate"]).read_bytes()
            ).hexdigest(),
        )
        attest_workflow = (
            ROOT / ".gitea/workflows/attest-existing.yml"
        ).read_text()
        self.assertIn("workflow_dispatch:", attest_workflow)
        self.assertNotIn("pull_request:", attest_workflow)
        self.assertIn(
            "scripts/attestation_target.py shell",
            attest_workflow,
        )
        self.assertIn(
            "scripts/publish_attestation.sh",
            attest_workflow,
        )

    def test_publication_is_idempotent_only_for_the_same_tested_image(self) -> None:
        publisher = (ROOT / "scripts/publish_image.sh").read_text()
        self.assertIn("preflight|publish", publisher)
        self.assertIn('case "${status}"', publisher)
        self.assertIn('docker pull "${digest_image}"', publisher)
        self.assertIn('[ "${digest_id}" = "${source_id}" ]', publisher)
        self.assertIn("published digest does not match the tested local image", publisher)


if __name__ == "__main__":
    unittest.main()
