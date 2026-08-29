from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLISHER = ROOT / "scripts/publish_image.sh"
SOURCE_ID = "sha256:" + ("a" * 64)
MATERIAL_DIGEST = "sha256:" + ("3" * 64)
RUNNER_EVIDENCE_DIGEST = "sha256:" + ("5" * 64)
RELEASE_EVIDENCE_DIGEST = "sha256:" + ("7" * 64)
RELEASE_EVIDENCE_URI = (
    "https://gitea.misaka.ai/api/packages/inator3000/generic/"
    f"release-evidence/python-3.14.6-r2.evidence-{'7' * 64}/release-evidence.json"
)
REVISION = "7" * 40
REPOSITORY = "registry.example/inator/python-runtime"
TAG = "3.14.6-r2"


def compact(document: object) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode()


class PublishImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.ci_kit = self.root / "ci-kit"
        self.objects = self.root / "objects"
        self.bin.mkdir()
        self.objects.mkdir()
        (self.ci_kit / "scripts").mkdir(parents=True)
        self.trace = self.root / "trace"
        self.stage_digest = self._make_image("stage-invocation", RUNNER_EVIDENCE_DIGEST)
        self.retry_digest = self._make_image("prior-invocation", "sha256:" + ("6" * 64))
        self.fake_attestation_config = self.root / "fake-attestation-config.json"
        self.fake_attestation_config.write_text('{"forged":true}')
        self._write_executable(
            self.bin / "docker",
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            printf 'docker %s\\n' "$*" >> "${TRACE}"
            if [ "$1 $2" = "image inspect" ]; then
              printf '%s\\n' "${SOURCE_ID}"
            elif [ "$1" = push ]; then
              printf 'digest: %s size: 1234\\n' "${STAGE_DIGEST}"
            fi
            """,
        )
        self._write_executable(
            self.bin / "curl",
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            printf 'curl %s\\n' "$*" >> "${TRACE}"
            output=
            headers=
            method=GET
            url=
            while [ "$#" -gt 0 ]; do
              case "$1" in
                --output|--dump-header|--write-out|--netrc-file|--header|--data-binary)
                  case "$1" in
                    --output) output="$2" ;;
                    --dump-header) headers="$2" ;;
                    --data-binary) data_binary="$2" ;;
                  esac
                  shift 2
                  ;;
                --request) method="$2"; shift 2 ;;
                http*) url="$1"; shift ;;
                *) shift ;;
              esac
            done
            : "${output:?}"
            if [[ "${url}" == */blobs/* ]]; then
              digest="${url##*/}"
              if [ "${digest}" = "${ATTESTATION_CONFIG_DIGEST}" ]; then
                case "${ATTESTATION_CONFIG_MODE}" in
                  missing)
                    printf '{}' > "${output}"
                    printf '404'
                    exit 0
                    ;;
                  fake)
                    cp "${FAKE_ATTESTATION_CONFIG}" "${output}"
                    printf '200'
                    exit 0
                    ;;
                esac
              fi
              cp "${OBJECTS}/${digest#sha256:}.blob" "${output}"
              printf '200'
              exit 0
            fi
            reference="${url##*/manifests/}"
            if [ "${method}" = PUT ]; then
              cp "${data_binary#@}" "${OBJECTS}/${STAGE_DIGEST#sha256:}.blob"
              printf 'Docker-Content-Digest: %s\\r\\n' "${STAGE_DIGEST}" > "${headers}"
              printf '{}' > "${output}"
              touch "${PROMOTED}"
              printf '201'
              exit 0
            fi
            case "${reference}" in
              "${FINAL_TAG}")
                case "${REGISTRY_MODE}" in
                  missing)
                    if [ ! -f "${PROMOTED}" ]; then
                      : > "${headers}"
                      printf '{}' > "${output}"
                      printf '404'
                      exit 0
                    fi
                    digest="${STAGE_DIGEST}"
                    ;;
                  raced)
                    if [ ! -f "${PROMOTED}" ]; then
                      : > "${headers}"
                      printf '{}' > "${output}"
                      printf '404'
                      exit 0
                    fi
                    digest="${RETRY_DIGEST}"
                    ;;
                  existing) digest="${RETRY_DIGEST}" ;;
                  *) echo "unexpected registry mode" >&2; exit 2 ;;
                esac
                ;;
              runtime-stage-*) digest="${STAGE_DIGEST}" ;;
              sha256:*) digest="${reference}" ;;
              *) echo "unexpected manifest reference: ${reference}" >&2; exit 2 ;;
            esac
            cp "${OBJECTS}/${digest#sha256:}.blob" "${output}"
            media_type="$(cat "${OBJECTS}/${digest#sha256:}.type")"
            {
              printf 'Content-Type: %s\\r\\n' "${media_type}"
              printf 'Docker-Content-Digest: %s\\r\\n' "${digest}"
            } > "${headers}"
            printf '200'
            """,
        )
        parser = self.ci_kit / "scripts/registry_manifest_digest.py"
        parser.write_text(
            textwrap.dedent(
                """\
                import argparse
                import re
                from pathlib import Path

                parser = argparse.ArgumentParser()
                parser.add_argument("--headers", type=Path)
                parser.add_argument("--push-output", type=Path)
                args = parser.parse_args()
                source = args.headers or args.push_output
                match = re.search(r"sha256:[0-9a-f]{64}", source.read_text())
                if match is None:
                    raise SystemExit("digest unavailable")
                print(match.group(0))
                """
            )
        )
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "TRACE": str(self.trace),
            "OBJECTS": str(self.objects),
            "PROMOTED": str(self.root / "promoted"),
            "REGISTRY_USER": "fixture-user",
            "REGISTRY_PASSWORD": "fixture-password",
            "SOURCE_ID": SOURCE_ID,
            "STAGE_DIGEST": self.stage_digest,
            "RETRY_DIGEST": self.retry_digest,
            "FINAL_TAG": TAG,
            "ATTESTATION_CONFIG_DIGEST": self.attestation_config_digest,
            "ATTESTATION_CONFIG_MODE": "valid",
            "FAKE_ATTESTATION_CONFIG": str(self.fake_attestation_config),
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _write_executable(path: Path, source: str) -> None:
        path.write_text(textwrap.dedent(source))
        path.chmod(0o755)

    def _store(
        self, payload: bytes, media_type: str = "application/octet-stream"
    ) -> str:
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        (self.objects / f"{digest.removeprefix('sha256:')}.blob").write_bytes(payload)
        (self.objects / f"{digest.removeprefix('sha256:')}.type").write_text(media_type)
        return digest

    def _make_image(self, invocation: str, runner_evidence_digest: str) -> str:
        config = compact(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "Labels": {
                        "ai.misaka.inator.runtime.kind": "python-runtime",
                        "org.opencontainers.image.revision": REVISION,
                        "org.opencontainers.image.source": (
                            "https://gitea.misaka.ai/inator3000/runtime-images"
                        ),
                        "org.opencontainers.image.version": TAG,
                    }
                },
            }
        )
        config_digest = self._store(config)
        runnable = compact(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": len(config),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": "sha256:" + ("4" * 64),
                        "size": 10,
                    }
                ],
            }
        )
        runnable_digest = self._store(
            runnable, "application/vnd.oci.image.manifest.v1+json"
        )
        subject = [
            {
                "name": (f"pkg:docker/{REPOSITORY}@{TAG}?platform=linux%2Famd64"),
                "digest": {"sha256": runnable_digest.removeprefix("sha256:")},
            }
        ]
        sbom = compact(
            {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://spdx.dev/Document",
                "subject": subject,
                "predicate": {
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "creationInfo": {"creators": ["Tool: buildkit"]},
                    "dataLicense": "CC0-1.0",
                    "documentNamespace": "https://example.invalid/sbom/1",
                    "packages": [{"SPDXID": "SPDXRef-Package-runtime"}],
                    "spdxVersion": "SPDX-2.3",
                },
            }
        )
        provenance = compact(
            {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://slsa.dev/provenance/v1",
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
                                        runner_evidence_digest
                                    ),
                                    "build-arg:RELEASE_AUTHORITY_EVIDENCE_SHA256": (
                                        RELEASE_EVIDENCE_DIGEST
                                    ),
                                    "build-arg:RELEASE_AUTHORITY_EVIDENCE_URI": (
                                        RELEASE_EVIDENCE_URI
                                    ),
                                    "build-arg:RUNTIME_VERSION": TAG,
                                    "target": "runtime",
                                },
                            }
                        },
                        "internalParameters": {"buildConfig": {"llbDefinition": [1]}},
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
                            "invocationID": invocation,
                            "buildkit_completeness": {"request": True},
                        }
                    },
                },
            }
        )
        sbom_digest = self._store(sbom)
        provenance_digest = self._store(provenance)
        attestation_config = compact({})
        attestation_config_digest = self._store(attestation_config)
        self.attestation_config_digest = attestation_config_digest
        attestation = compact(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "artifactType": ("application/vnd.docker.attestation.manifest.v1+json"),
                "config": {
                    "mediaType": "application/vnd.oci.empty.v1+json",
                    "digest": attestation_config_digest,
                    "size": len(attestation_config),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.in-toto+json",
                        "digest": sbom_digest,
                        "size": len(sbom),
                        "annotations": {
                            "in-toto.io/predicate-type": "https://spdx.dev/Document"
                        },
                    },
                    {
                        "mediaType": "application/vnd.in-toto+json",
                        "digest": provenance_digest,
                        "size": len(provenance),
                        "annotations": {
                            "in-toto.io/predicate-type": (
                                "https://slsa.dev/provenance/v1"
                            )
                        },
                    },
                ],
                "subject": {
                    "digest": runnable_digest,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "size": len(runnable),
                },
            }
        )
        attestation_digest = self._store(
            attestation, "application/vnd.oci.image.manifest.v1+json"
        )
        root = compact(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": runnable_digest,
                        "size": len(runnable),
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": attestation_digest,
                        "size": len(attestation),
                        "annotations": {
                            "vnd.docker.reference.digest": runnable_digest,
                            "vnd.docker.reference.type": "attestation-manifest",
                        },
                        "platform": {"architecture": "unknown", "os": "unknown"},
                    },
                ],
            }
        )
        return self._store(root, "application/vnd.oci.image.index.v1+json")

    def run_publisher(
        self,
        *,
        mode: str,
        source: str = "python-runtime:candidate",
        registry_mode: str,
        attestation_config_mode: str = "valid",
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                str(PUBLISHER),
                source,
                REPOSITORY,
                TAG,
                str(self.ci_kit),
                mode,
                REVISION,
                TAG,
                "python-runtime",
                "runtime",
                "RUNTIME_VERSION",
                MATERIAL_DIGEST,
                RUNNER_EVIDENCE_DIGEST,
                RELEASE_EVIDENCE_DIGEST,
                RELEASE_EVIDENCE_URI,
            ],
            env={
                **self.env,
                "REGISTRY_MODE": registry_mode,
                "ATTESTATION_CONFIG_MODE": attestation_config_mode,
            },
            check=False,
            text=True,
            capture_output=True,
        )

    def test_missing_tag_preflight_does_not_push(self) -> None:
        result = self.run_publisher(mode="preflight", registry_mode="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("docker push", self.trace.read_text())

    def test_stage_pushes_and_verifies_the_raw_attestation_graph(self) -> None:
        result = self.run_publisher(mode="stage", registry_mode="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{REPOSITORY}@{self.stage_digest}")
        trace = self.trace.read_text()
        self.assertIn("docker push", trace)
        self.assertIn("/blobs/sha256:", trace)

    def test_retry_keeps_the_attempt_digest_when_a_discovery_tag_exists(self) -> None:
        result = self.run_publisher(
            mode="promote",
            source=f"{REPOSITORY}@{self.stage_digest}",
            registry_mode="existing",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{REPOSITORY}@{self.stage_digest}")
        self.assertNotIn("--request PUT", self.trace.read_text())

    def test_missing_final_is_promoted_by_copying_the_verified_index(self) -> None:
        result = self.run_publisher(
            mode="promote",
            source=f"{REPOSITORY}@{self.stage_digest}",
            registry_mode="missing",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{REPOSITORY}@{self.stage_digest}")
        self.assertIn("--request PUT", self.trace.read_text())

    def test_fresh_create_rejects_a_concurrently_replaced_final_tag(self) -> None:
        result = self.run_publisher(
            mode="promote",
            source=f"{REPOSITORY}@{self.stage_digest}",
            registry_mode="raced",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exact staged digest", result.stderr)

    def test_missing_attestation_config_fails_closed(self) -> None:
        result = self.run_publisher(
            mode="stage",
            registry_mode="missing",
            attestation_config_mode="missing",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("registry blob fetch failed closed", result.stderr)

    def test_forged_attestation_config_fails_closed(self) -> None:
        result = self.run_publisher(
            mode="stage",
            registry_mode="missing",
            attestation_config_mode="fake",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("registry blob does not match its digest", result.stderr)


if __name__ == "__main__":
    unittest.main()
