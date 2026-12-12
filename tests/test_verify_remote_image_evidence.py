from __future__ import annotations

import copy
import unittest

from scripts.verify_remote_image_evidence import (
    SLSA_V1_PREDICATE,
    SPDX_PREDICATE,
    EvidenceError,
    expected_subject_name,
    verify,
)

REVISION = "a" * 40
ROOT_DIGEST = "sha256:" + ("b" * 64)
RUNNABLE_DIGEST = "sha256:" + ("c" * 64)
ATTESTATION_DIGEST = "sha256:" + ("d" * 64)
CONFIG_DIGEST = "sha256:" + ("e" * 64)
ATTESTATION_CONFIG_DIGEST = "sha256:" + ("f" * 64)
SBOM_DIGEST = "sha256:" + ("1" * 64)
PROVENANCE_DIGEST = "sha256:" + ("2" * 64)
MATERIAL_DIGEST = "sha256:" + ("3" * 64)
RUNNER_EVIDENCE_DIGEST = "sha256:" + ("5" * 64)
RELEASE_EVIDENCE_DIGEST = "sha256:" + ("6" * 64)
RELEASE_EVIDENCE_URI = (
    "https://gitea.misaka.ai/api/packages/inator3000/generic/"
    f"release-evidence/signer-3.14.6-r2.evidence-{'6' * 64}/release-evidence.json"
)
REPOSITORY = "gitea.misaka.ai/inator3000/signer-runtime"
TAG = "3.14.6-r2"


def evidence() -> dict[str, object]:
    root = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": RUNNABLE_DIGEST,
                "size": 700,
                "platform": {"architecture": "amd64", "os": "linux"},
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": ATTESTATION_DIGEST,
                "size": 800,
                "annotations": {
                    "vnd.docker.reference.digest": RUNNABLE_DIGEST,
                    "vnd.docker.reference.type": "attestation-manifest",
                },
                "platform": {"architecture": "unknown", "os": "unknown"},
            },
        ],
    }
    runnable = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": CONFIG_DIGEST,
            "size": 900,
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": "sha256:" + ("4" * 64),
                "size": 1000,
            }
        ],
    }
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Labels": {
                "ai.misaka.inator.runtime.kind": "signer-runtime",
                "org.opencontainers.image.revision": REVISION,
                "org.opencontainers.image.source": (
                    "https://github.com/inator3000/runtime-images"
                ),
                "org.opencontainers.image.version": TAG,
            }
        },
    }
    attestation = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.docker.attestation.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": ATTESTATION_CONFIG_DIGEST,
            "size": 2,
        },
        "layers": [
            {
                "mediaType": "application/vnd.in-toto+json",
                "digest": SBOM_DIGEST,
                "size": 1100,
                "annotations": {"in-toto.io/predicate-type": SPDX_PREDICATE},
            },
            {
                "mediaType": "application/vnd.in-toto+json",
                "digest": PROVENANCE_DIGEST,
                "size": 1200,
                "annotations": {"in-toto.io/predicate-type": SLSA_V1_PREDICATE},
            },
        ],
        "subject": {
            "digest": RUNNABLE_DIGEST,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "size": 700,
        },
    }
    subject = [
        {
            "name": expected_subject_name(REPOSITORY, TAG),
            "digest": {"sha256": RUNNABLE_DIGEST.removeprefix("sha256:")},
        }
    ]
    statements = {
        SBOM_DIGEST: {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": SPDX_PREDICATE,
            "subject": subject,
            "predicate": {
                "SPDXID": "SPDXRef-DOCUMENT",
                "creationInfo": {"creators": ["Tool: buildkit"]},
                "dataLicense": "CC0-1.0",
                "documentNamespace": "https://example.invalid/sbom/1",
                "packages": [{"SPDXID": "SPDXRef-Package-runtime"}],
                "spdxVersion": "SPDX-2.3",
            },
        },
        PROVENANCE_DIGEST: {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": SLSA_V1_PREDICATE,
            "subject": subject,
            "predicate": {
                "buildDefinition": {
                    "buildType": (
                        "https://github.com/moby/buildkit/blob/master/docs/"
                        "attestations/slsa-definitions.md"
                    ),
                    "externalParameters": {
                        "request": {
                            "frontend": "dockerfile.v0",
                            "args": {
                                "build-arg:IMAGE_REVISION": REVISION,
                                "build-arg:RELEASE_RUNNER_EVIDENCE_SHA256": (
                                    RUNNER_EVIDENCE_DIGEST
                                ),
                                "build-arg:RELEASE_AUTHORITY_EVIDENCE_SHA256": (
                                    RELEASE_EVIDENCE_DIGEST
                                ),
                                "build-arg:RELEASE_AUTHORITY_EVIDENCE_URI": (
                                    RELEASE_EVIDENCE_URI
                                ),
                                "build-arg:SIGNER_VERSION": TAG,
                                "target": "signer-runtime",
                            },
                        }
                    },
                    "internalParameters": {"buildConfig": {"llbDefinition": ["step"]}},
                    "resolvedDependencies": [
                        {
                            "uri": "pkg:docker/python@3.14",
                            "digest": {
                                "sha256": MATERIAL_DIGEST.removeprefix("sha256:")
                            },
                        }
                    ],
                },
                "runDetails": {
                    "metadata": {
                        "invocationID": "invocation-1",
                        "buildkit_completeness": {"request": True},
                    }
                },
            },
        },
    }
    return {
        "root": root,
        "runnable": runnable,
        "config": config,
        "attestation": attestation,
        "attestation_config": {},
        "statements": statements,
    }


def verify_fixture(documents: dict[str, object]) -> dict[str, object]:
    return verify(
        root=documents["root"],
        runnable=documents["runnable"],
        config=documents["config"],
        attestation=documents["attestation"],
        attestation_config=documents["attestation_config"],
        statements=documents["statements"],
        reference=f"{REPOSITORY}@{ROOT_DIGEST}",
        repository=REPOSITORY,
        tag=TAG,
        revision=REVISION,
        version=TAG,
        kind="signer-runtime",
        target="signer-runtime",
        version_arg="SIGNER_VERSION",
        material_digests={MATERIAL_DIGEST},
        runner_evidence_digest=RUNNER_EVIDENCE_DIGEST,
        release_evidence_digest=RELEASE_EVIDENCE_DIGEST,
        release_evidence_uri=RELEASE_EVIDENCE_URI,
    )


class RemoteImageEvidenceTests(unittest.TestCase):
    def test_accepts_raw_digest_bound_sbom_and_slsa_v1_statements(self) -> None:
        receipt = verify_fixture(evidence())
        self.assertEqual(receipt["imageDigest"], ROOT_DIGEST)
        self.assertEqual(receipt["runnableManifestDigest"], RUNNABLE_DIGEST)
        self.assertEqual(receipt["attestationManifestDigest"], ATTESTATION_DIGEST)

    def test_rejects_a_statement_for_another_subject_name_or_digest(self) -> None:
        for field in ("name", "digest"):
            with self.subTest(field=field):
                documents = copy.deepcopy(evidence())
                subject = documents["statements"][SBOM_DIGEST]["subject"][0]
                if field == "name":
                    subject["name"] = "pkg:docker/attacker/image@latest"
                else:
                    subject["digest"]["sha256"] = "f" * 64
                with self.assertRaisesRegex(EvidenceError, "subject"):
                    verify_fixture(documents)

    def test_rejects_wrong_image_labels_or_build_arguments(self) -> None:
        for field in ("labels", "build args"):
            with self.subTest(field=field):
                documents = copy.deepcopy(evidence())
                if field == "labels":
                    documents["config"]["config"]["Labels"][
                        "org.opencontainers.image.revision"
                    ] = "f" * 40
                else:
                    documents["statements"][PROVENANCE_DIGEST]["predicate"][
                        "buildDefinition"
                    ]["externalParameters"]["request"]["args"][
                        "build-arg:IMAGE_REVISION"
                    ] = "f" * 40
                with self.assertRaises(EvidenceError):
                    verify_fixture(documents)

    def test_a_new_release_must_name_the_public_source_repository(self) -> None:
        # GHCR links a package to its repository through this label, so a
        # release that still names the private Gitea repository is refused.
        documents = copy.deepcopy(evidence())
        documents["config"]["config"]["Labels"][
            "org.opencontainers.image.source"
        ] = "https://gitea.misaka.ai/inator3000/runtime-images"
        with self.assertRaises(EvidenceError):
            verify_fixture(documents)

    def test_accepts_either_buildkit_spelling_of_the_invocation_identity(
        self,
    ) -> None:
        # Current BuildKit (the release VM) writes the SLSA v1 schema's
        # `invocationId`; BuildKit 0.26.2 wrote `invocationID`.
        documents = copy.deepcopy(evidence())
        metadata = documents["statements"][PROVENANCE_DIGEST]["predicate"][
            "runDetails"
        ]["metadata"]
        metadata["invocationId"] = metadata.pop("invocationID")
        verify_fixture(documents)

        metadata["invocationID"] = "invocation-2"
        with self.assertRaisesRegex(EvidenceError, "ambiguous"):
            verify_fixture(documents)

        del metadata["invocationID"]
        del metadata["invocationId"]
        with self.assertRaisesRegex(EvidenceError, "invocation identity is missing"):
            verify_fixture(documents)

        metadata["invocationId"] = ""
        with self.assertRaisesRegex(EvidenceError, "invocation identity is missing"):
            verify_fixture(documents)

    def test_rejects_unbound_runner_evidence(self) -> None:
        documents = copy.deepcopy(evidence())
        args = documents["statements"][PROVENANCE_DIGEST]["predicate"][
            "buildDefinition"
        ]["externalParameters"]["request"]["args"]
        del args["build-arg:RELEASE_RUNNER_EVIDENCE_SHA256"]
        with self.assertRaisesRegex(EvidenceError, "runner evidence"):
            verify_fixture(documents)

        documents = copy.deepcopy(evidence())
        args = documents["statements"][PROVENANCE_DIGEST]["predicate"][
            "buildDefinition"
        ]["externalParameters"]["request"]["args"]
        del args["build-arg:RELEASE_AUTHORITY_EVIDENCE_SHA256"]
        with self.assertRaisesRegex(EvidenceError, "authority evidence"):
            verify_fixture(documents)

        documents = copy.deepcopy(evidence())
        args = documents["statements"][PROVENANCE_DIGEST]["predicate"][
            "buildDefinition"
        ]["externalParameters"]["request"]["args"]
        args["build-arg:RELEASE_AUTHORITY_EVIDENCE_URI"] = (
            "https://attacker.invalid/release-evidence.json"
        )
        with self.assertRaisesRegex(EvidenceError, "evidence URI"):
            verify_fixture(documents)

    def test_rejects_missing_pinned_material_or_empty_sbom(self) -> None:
        documents = copy.deepcopy(evidence())
        documents["statements"][PROVENANCE_DIGEST]["predicate"]["buildDefinition"][
            "resolvedDependencies"
        ] = []
        with self.assertRaisesRegex(EvidenceError, "dependencies"):
            verify_fixture(documents)

        documents = copy.deepcopy(evidence())
        documents["statements"][SBOM_DIGEST]["predicate"]["packages"] = []
        with self.assertRaisesRegex(EvidenceError, "SBOM"):
            verify_fixture(documents)

    def test_rejects_non_amd64_or_non_v1_attestations(self) -> None:
        documents = copy.deepcopy(evidence())
        documents["root"]["manifests"][0]["platform"]["architecture"] = "arm64"
        with self.assertRaisesRegex(EvidenceError, "amd64"):
            verify_fixture(documents)

        documents = copy.deepcopy(evidence())
        documents["statements"][PROVENANCE_DIGEST]["_type"] = (
            "https://in-toto.io/Statement/v2"
        )
        with self.assertRaisesRegex(EvidenceError, "identity"):
            verify_fixture(documents)

    def test_accepts_buildkit_v01_statements_and_pinned_gateway_frontend(
        self,
    ) -> None:
        # BuildKit 0.26 publishes both statements as in-toto v0.1 and records a
        # `# syntax=docker/dockerfile:1@sha256:…` build as the gateway frontend.
        documents = copy.deepcopy(evidence())
        for digest in (SBOM_DIGEST, PROVENANCE_DIGEST):
            documents["statements"][digest]["_type"] = (
                "https://in-toto.io/Statement/v0.1"
            )
        request = documents["statements"][PROVENANCE_DIGEST]["predicate"][
            "buildDefinition"
        ]["externalParameters"]["request"]
        frontend_image = "docker/dockerfile:1@sha256:" + ("8" * 64)
        request["frontend"] = "gateway.v0"
        request["args"]["source"] = frontend_image
        request["args"]["cmdline"] = frontend_image
        receipt = verify_fixture(documents)
        self.assertEqual(receipt["runnableManifestDigest"], RUNNABLE_DIGEST)

        for source in ("docker/dockerfile:1", "attacker/frontend@sha256:" + "8" * 64):
            with self.subTest(source=source):
                forged = copy.deepcopy(documents)
                args = forged["statements"][PROVENANCE_DIGEST]["predicate"][
                    "buildDefinition"
                ]["externalParameters"]["request"]["args"]
                args["source"] = source
                args["cmdline"] = source
                with self.assertRaisesRegex(EvidenceError, "gateway frontend"):
                    verify_fixture(forged)

    def test_rejects_missing_config_descriptor_or_untrusted_runnable_layer(
        self,
    ) -> None:
        documents = copy.deepcopy(evidence())
        del documents["attestation"]["config"]
        with self.assertRaisesRegex(EvidenceError, "attestation config"):
            verify_fixture(documents)

        documents = copy.deepcopy(evidence())
        documents["runnable"]["layers"][0]["mediaType"] = (
            "application/vnd.attacker.layer"
        )
        with self.assertRaisesRegex(EvidenceError, "layer media type"):
            verify_fixture(documents)

    def test_rejects_a_semantically_forged_attestation_config(self) -> None:
        documents = copy.deepcopy(evidence())
        documents["attestation_config"] = {"forged": True}
        with self.assertRaisesRegex(EvidenceError, "not empty"):
            verify_fixture(documents)

    def test_accepts_the_legacy_buildkit_attestation_image_config(self) -> None:
        documents = copy.deepcopy(evidence())
        documents["attestation"]["config"]["mediaType"] = (
            "application/vnd.oci.image.config.v1+json"
        )
        del documents["attestation"]["artifactType"]
        del documents["attestation"]["subject"]
        documents["attestation_config"] = {
            "architecture": "unknown",
            "os": "unknown",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    SBOM_DIGEST,
                    PROVENANCE_DIGEST,
                ],
            },
        }
        verify_fixture(documents)

        documents["attestation_config"]["rootfs"]["diff_ids"][0] = "sha256:" + (
            "7" * 64
        )
        with self.assertRaisesRegex(EvidenceError, "legacy attestation"):
            verify_fixture(documents)

    def test_rejects_an_oci_artifact_config_not_bound_to_the_runnable(self) -> None:
        documents = copy.deepcopy(evidence())
        documents["attestation"]["subject"]["digest"] = "sha256:" + ("9" * 64)
        with self.assertRaisesRegex(EvidenceError, "not bound"):
            verify_fixture(documents)


if __name__ == "__main__":
    unittest.main()
