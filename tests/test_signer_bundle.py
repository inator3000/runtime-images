from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from scripts import signer_bundle
from scripts.signer_bundle import (
    BundleError,
    attest,
    build,
    canonicalize_sbom,
    canonicalize_scan,
    compare_artifacts,
    compare_sources,
    validate_fixable_fixture,
    verify,
)

REVISION = "1" * 40
AGENT_KIT_REVISION = "2" * 40
VERSION = "3.14.6-agent-kit0.2.0-r3"
SYFT_IMAGE = "anchore/syft:v1.51.0@sha256:" + "7" * 64
GRYPE_IMAGE = "anchore/grype:v0.117.0@sha256:" + "8" * 64
GRYPE_DB_URL = "https://grype.anchore.io/databases/v6/test.tar.zst"
GRYPE_DB_SHA256 = "9" * 64
GRYPE_DB_BUILT = "2026-08-28T09:21:39Z"
GRYPE_DB_SCHEMA = "v6.1.9"
SCANNED_AT = datetime(2026, 8, 29, 12, 0, tzinfo=UTC)
OPENSSL_VERSION = "3.5.7-1"
PACKAGE_VERSIONS = {
    "inator-agent-kit": "1.0.0",
    "cryptography": "1.0.0",
    "cffi": "1.0.0",
    "pycparser": "1.0.0",
    "libssl3t64": OPENSSL_VERSION,
    "openssl": OPENSSL_VERSION,
    "openssl-provider-legacy": OPENSSL_VERSION,
}
PATCHED_PATH = "/usr/local/lib/python3.14/html/parser.py"
PATCHED_PAYLOAD = b"patched html parser"
PATCHED_SHA256 = hashlib.sha256(PATCHED_PAYLOAD).hexdigest()
VEX_CVE = "CVE-2026-15308"


def vex_document(
    *, status: str = "fixed", product: str = "pkg:generic/python@3.14.6"
) -> dict[str, object]:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://gitea.misaka.ai/inator3000/runtime-images/security/openvex/test",
        "author": "inator3000 Security",
        "role": "Document Creator",
        "timestamp": "2026-07-30T12:45:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": VEX_CVE},
                "products": [{"@id": product}],
                "status": status,
                "status_notes": "The exact patched source bytes are verified in the bundle.",
            }
        ],
    }


def security_evidence_document(*, backports: bool = True) -> dict[str, object]:
    return {
        "schemaVersion": 1,
        "python": {
            "version": "3.14.6",
            "upstreamImage": "python:3.14@sha256:" + "3" * 64,
        },
        "uv": {
            "version": "1.0.0",
            "artifactSha256": "4" * 64,
            "artifact": "uv.whl",
        },
        "backports": [
            {
                "vulnerability": VEX_CVE,
                "upstreamCommit": "5" * 40,
                "path": PATCHED_PATH,
                "originalSha256": "6" * 64,
                "patchedSha256": PATCHED_SHA256,
            }
        ]
        if backports
        else [],
    }


def ignored_match(
    *, vulnerability: str = VEX_CVE, product: str = "pkg:generic/python@3.14.6"
) -> dict[str, object]:
    return {
        "artifact": {
            "locations": [
                {
                    "accessPath": "/usr/local/bin/python3.14",
                    "path": "/usr/local/bin/python3.14",
                }
            ],
            "name": "python",
            "purl": product,
            "type": "binary",
            "version": "3.14.6",
        },
        "appliedIgnoreRules": [{"namespace": "vex", "vex-status": "fixed"}],
        "vulnerability": {
            "fix": {"state": "fixed", "versions": ["3.14.7"]},
            "id": vulnerability,
            "namespace": "nvd:cpe",
            "severity": "High",
        },
    }


def add_file(
    archive: tarfile.TarFile, name: str, payload: bytes, *, mode: int = 0o644
) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.mode = mode
    info.mtime = 1_999_999_999
    info.uid = 1234
    info.gid = 5678
    archive.addfile(info, io.BytesIO(payload))


def source_tar(
    path: Path,
    *,
    reverse: bool = False,
    log_payload: bytes = b"apt log generated at build time",
    certificate_payload: bytes = b"certificate",
    ldconfig_cache_payload: bytes | None = None,
    patched_payload: bytes = PATCHED_PAYLOAD,
    openvex: bool = True,
) -> None:
    members = [
        (
            "var/lib/dpkg/status",
            f"Package: libssl3t64\nVersion: {OPENSSL_VERSION}\nArchitecture: amd64\n\n".encode(),
            0o644,
        ),
        (
            "usr/local/lib/python3.14/site-packages/demo-1.0.dist-info/METADATA",
            b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n\n",
            0o644,
        ),
        ("usr/local/bin/python3.14", b"portable-python", 0o755),
        (PATCHED_PATH.lstrip("/"), patched_payload, 0o644),
        (
            "usr/share/inator3000/security/evidence.json",
            (
                json.dumps(security_evidence_document(backports=openvex), indent=2)
                + "\n"
            ).encode(),
            0o644,
        ),
        ("etc/ssl/certs/ca-certificates.crt", certificate_payload, 0o644),
        ("var/log/dpkg.log", log_payload, 0o644),
        ("tmp/ignored", b"runtime-state", 0o666),
    ]
    if openvex:
        members.append(
            (
                "usr/share/inator3000/security/openvex.json",
                (json.dumps(vex_document(), indent=2) + "\n").encode(),
                0o644,
            )
        )
    if ldconfig_cache_payload is not None:
        members.append(
            (
                "var/cache/ldconfig/aux-cache",
                ldconfig_cache_payload,
                0o444,
            )
        )
    if reverse:
        members.reverse()
    with tarfile.open(path, "w") as archive:
        for name, payload, mode in members:
            add_file(archive, name, payload, mode=mode)
        link = tarfile.TarInfo("usr/local/bin/python")
        link.type = tarfile.SYMTYPE
        link.linkname = "python3.14"
        link.mode = 0o777
        archive.addfile(link)


class SignerBundleTests(unittest.TestCase):
    def build(self, root: Path, source: Path, suffix: str) -> tuple[Path, Path]:
        artifact = root / f"bundle-{suffix}.tar.gz"
        sbom = root / f"bundle-{suffix}.spdx.json"
        result = build(
            source=source,
            artifact=artifact,
            sbom=sbom,
            source_revision=REVISION,
            signer_version=VERSION,
            agent_kit_revision=AGENT_KIT_REVISION,
        )
        self.assertEqual(result["identity"]["source_revision"], REVISION)
        return artifact, sbom

    def vex_evidence(self, root: Path) -> tuple[Path, Path]:
        vex = root / "openvex.json"
        evidence = root / "security-evidence.json"
        vex.write_text(json.dumps(vex_document(), indent=2) + "\n", encoding="utf-8")
        evidence.write_text(
            json.dumps(security_evidence_document(), indent=2) + "\n",
            encoding="utf-8",
        )
        return vex, evidence

    def evidence_without_backports(self, root: Path) -> Path:
        evidence = root / "security-evidence.json"
        evidence.write_text(
            json.dumps(security_evidence_document(backports=False), indent=2) + "\n",
            encoding="utf-8",
        )
        return evidence

    def scan(
        self,
        root: Path,
        sbom: Path,
        matches: list[dict[str, object]],
        *,
        ignored_matches: list[dict[str, object]] | None = None,
        openvex: bool = True,
        now: datetime = SCANNED_AT,
    ) -> Path:
        raw = root / "raw-grype.json"
        raw.write_text(
            json.dumps(
                {
                    "ignoredMatches": (
                        ([ignored_match()] if openvex else [])
                        if ignored_matches is None
                        else ignored_matches
                    ),
                    "matches": matches,
                }
            ),
            encoding="utf-8",
        )
        scan = root / "signer-bundle.grype.json"
        if openvex:
            vex, evidence = self.vex_evidence(root)
        else:
            vex, evidence = None, self.evidence_without_backports(root)
        canonicalize_scan(
            raw=raw,
            output=scan,
            sbom=sbom,
            scanner_image=GRYPE_IMAGE,
            database_url=GRYPE_DB_URL,
            database_sha256=GRYPE_DB_SHA256,
            database_built=GRYPE_DB_BUILT,
            database_schema=GRYPE_DB_SCHEMA,
            vex=vex,
            security_evidence=evidence,
            source_revision=REVISION,
            now=now,
        )
        return scan

    def versions(self, root: Path) -> Path:
        versions = root / "versions.json"
        versions.write_text(
            json.dumps(
                {
                    "grype": {
                        "database": {
                            "built": GRYPE_DB_BUILT,
                            "schemaVersion": GRYPE_DB_SCHEMA,
                            "sha256": GRYPE_DB_SHA256,
                            "url": GRYPE_DB_URL,
                        },
                        "image": GRYPE_IMAGE,
                    },
                    "syft": {"image": SYFT_IMAGE},
                    "python": {
                        "image": "python:3.14@sha256:" + "3" * 64,
                        "version": "3.14.6",
                    },
                    "uv": {"sha256": "4" * 64, "version": "1.0.0"},
                    "openssl": {"debianVersion": OPENSSL_VERSION},
                    "signer": {
                        name: {
                            "artifact": f"https://example.invalid/{name}",
                            "sha256": digit * 64,
                            "version": "1.0.0",
                        }
                        for name, digit in (
                            ("agentKit", "4"),
                            ("cryptography", "5"),
                            ("cffi", "6"),
                            ("pycparser", "7"),
                        )
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return versions

    def syft_sbom(self, root: Path, suffix: str = "release") -> Path:
        raw = root / f"raw-syft-{suffix}.json"
        packages = []
        for index, (name, version) in enumerate(PACKAGE_VERSIONS.items()):
            kind = (
                "deb/debian"
                if name
                in {
                    "libssl3t64",
                    "openssl",
                    "openssl-provider-legacy",
                }
                else "pypi"
            )
            packages.append(
                {
                    "SPDXID": f"SPDXRef-Package-{index}",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceLocator": f"pkg:{kind}/{name}@{version}",
                            "referenceType": "purl",
                        }
                    ],
                    "filesAnalyzed": False,
                    "name": name,
                    "supplier": "NOASSERTION",
                    "versionInfo": version,
                }
            )
        raw.write_text(
            json.dumps(
                {
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "comment": "volatile upstream comment",
                    "creationInfo": {
                        "created": "2026-08-28T19:00:00Z",
                        "creators": ["Tool: syft-1.51.0"],
                    },
                    "dataLicense": "CC0-1.0",
                    "documentNamespace": "https://anchore.invalid/random",
                    "name": "volatile-name",
                    "packages": list(reversed(packages)),
                    "spdxVersion": "SPDX-2.3",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        output = root / f"bundle-{suffix}.syft.spdx.json"
        canonicalize_sbom(
            raw=raw,
            output=output,
            source_revision=REVISION,
            signer_version=VERSION,
            syft_image=SYFT_IMAGE,
        )
        return output

    def test_bundle_is_deterministic_normalized_and_self_verifying(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first_source = root / "first.tar"
            second_source = root / "second.tar"
            source_tar(first_source)
            source_tar(second_source, reverse=True)
            first, first_sbom = self.build(root, first_source, "first")
            second, second_sbom = self.build(root, second_source, "second")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(first_sbom.read_bytes(), second_sbom.read_bytes())
            verified = verify(first)
            self.assertEqual(
                verified["identity"]["runtime_id"], "inator-standalone-signer-v1"
            )
            with tarfile.open(first, "r:gz") as archive:
                names = archive.getnames()
                self.assertEqual(names, sorted(names))
                self.assertNotIn("tmp/ignored", names)
                self.assertNotIn("var/log/dpkg.log", names)
                executable = archive.getmember("usr/local/bin/python3.14")
                data = archive.getmember("etc/ssl/certs/ca-certificates.crt")
                self.assertEqual(executable.mode, 0o555)
                self.assertEqual(data.mode, 0o444)
            sbom = json.loads(first_sbom.read_bytes())
            packages = {
                (item["name"], item["versionInfo"]) for item in sbom["packages"]
            }
            self.assertIn(("libssl3t64", "3.5.7-1"), packages)
            self.assertIn(("demo", "1.0"), packages)

    def test_only_nonsemantic_build_logs_may_vary_between_exports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first_source = root / "first.tar"
            second_source = root / "second.tar"
            source_tar(first_source, log_payload=b"first build timestamp and output")
            source_tar(second_source, log_payload=b"second build timestamp and output")

            diagnostics = io.StringIO()
            with redirect_stdout(diagnostics):
                comparison = compare_sources(first_source, second_source)
            self.assertEqual(
                comparison,
                {"excluded_differences": 1, "semantic_differences": 0},
            )
            output = diagnostics.getvalue()
            self.assertIn('"classification":"excluded-nonsemantic"', output)
            self.assertIn('"path":"var/log/dpkg.log"', output)
            self.assertNotIn("first build timestamp", output)
            self.assertNotIn("second build timestamp", output)

            first, _ = self.build(root, first_source, "first-logs")
            second, _ = self.build(root, second_source, "second-logs")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertTrue(compare_artifacts(first, second)["equal"])

    def test_generated_ldconfig_cache_must_be_removed_before_bundling(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source, ldconfig_cache_payload=b"inode-dependent cache")

            with self.assertRaisesRegex(
                BundleError,
                "generated runtime cache is present: var/cache/ldconfig/aux-cache",
            ):
                self.build(root, source, "ldconfig-cache")

    def test_semantic_export_difference_fails_with_digest_only_diagnostics(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first_source = root / "first.tar"
            second_source = root / "second.tar"
            source_tar(first_source, certificate_payload=b"first certificate payload")
            source_tar(second_source, certificate_payload=b"second certificate payload")

            diagnostics = io.StringIO()
            with (
                redirect_stdout(diagnostics),
                self.assertRaisesRegex(BundleError, "semantic file-tree differences"),
            ):
                compare_sources(first_source, second_source)
            output = diagnostics.getvalue()
            self.assertIn('"classification":"semantic"', output)
            self.assertIn('"path":"etc/ssl/certs/ca-certificates.crt"', output)
            self.assertNotIn("first certificate payload", output)
            self.assertNotIn("second certificate payload", output)

            first, _ = self.build(root, first_source, "first-semantic")
            second, _ = self.build(root, second_source, "second-semantic")
            diagnostics = io.StringIO()
            with (
                redirect_stdout(diagnostics),
                self.assertRaisesRegex(BundleError, "normalized signer bundles differ"),
            ):
                compare_artifacts(first, second)
            output = diagnostics.getvalue()
            self.assertIn("signer-bundle-left-sha256=", output)
            self.assertIn('"path":"etc/ssl/certs/ca-certificates.crt"', output)
            self.assertNotIn("first certificate payload", output)
            self.assertNotIn("second certificate payload", output)

    def test_hostile_source_nodes_are_rejected(self) -> None:
        cases = (
            ("../escape", tarfile.REGTYPE, b"escape", ""),
            ("safe/link", tarfile.SYMTYPE, b"", "../../../escape"),
            ("safe/device", tarfile.CHRTYPE, b"", ""),
        )
        for index, (name, kind, payload, target) in enumerate(cases):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.tar"
                with tarfile.open(source, "w") as archive:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    info.linkname = target
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload) if payload else None)
                with self.assertRaises(BundleError):
                    self.build(root, source, str(index))

    def test_duplicate_source_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            with tarfile.open(source, "w") as archive:
                add_file(archive, "usr/local/bin/python", b"one", mode=0o755)
                add_file(archive, "usr/local/bin/python", b"two", mode=0o755)
            with self.assertRaisesRegex(BundleError, "duplicate"):
                self.build(root, source, "duplicate")

    def test_non_directory_ancestor_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            with tarfile.open(source, "w") as archive:
                link = tarfile.TarInfo("usr/local/bin")
                link.type = tarfile.SYMTYPE
                link.linkname = "/outside"
                archive.addfile(link)
                add_file(archive, "usr/local/bin/python", b"payload", mode=0o755)
            with self.assertRaisesRegex(BundleError, "non-directory ancestor"):
                self.build(root, source, "ancestor")

    def test_exported_rootfs_hardlinks_are_materialized_as_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            with tarfile.open(source, "w") as archive:
                add_file(archive, "usr/bin/perl", b"payload", mode=0o755)
                link = tarfile.TarInfo("usr/bin/perl5.40.1")
                link.type = tarfile.LNKTYPE
                link.linkname = "usr/bin/perl"
                link.mode = 0o755
                archive.addfile(link)
            artifact, _ = self.build(root, source, "hardlink")
            with tarfile.open(artifact, "r:gz") as normalized:
                member = normalized.getmember("usr/bin/perl5.40.1")
                self.assertTrue(member.isfile())
                self.assertFalse(member.islnk())
                payload = normalized.extractfile(member)
                self.assertIsNotNone(payload)
                assert payload is not None
                self.assertEqual(payload.read(), b"payload")

    def test_unsafe_or_self_referential_hardlinks_are_rejected(self) -> None:
        for target in ("../../outside", "/absolute", "usr/bin/alias"):
            with (
                self.subTest(target=target),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                source = root / "source.tar"
                with tarfile.open(source, "w") as archive:
                    link = tarfile.TarInfo("usr/bin/alias")
                    link.type = tarfile.LNKTYPE
                    link.linkname = target
                    link.mode = 0o755
                    archive.addfile(link)
                with self.assertRaises(BundleError):
                    self.build(root, source, "hardlink")

    def test_truncated_bundle_and_changed_payload_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            artifact, _ = self.build(root, source, "valid")
            damaged = root / "damaged.tar.gz"
            damaged.write_bytes(artifact.read_bytes()[:-64])
            with self.assertRaises((BundleError, tarfile.TarError, EOFError)):
                verify(damaged)

    def test_attestation_binds_artifact_sbom_and_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            artifact, _ = self.build(root, source, "release")
            sbom = self.syft_sbom(root)
            scan = self.scan(root, sbom, [])
            versions = self.versions(root)
            metadata = root / "signer-bundle.json"
            provenance = root / "signer-bundle.intoto.json"
            checksums = root / "SHA256SUMS"
            vex, evidence = self.vex_evidence(root)
            attest(
                artifact=artifact,
                sbom=sbom,
                scan=scan,
                metadata=metadata,
                provenance=provenance,
                checksums=checksums,
                versions=versions,
                vex=vex,
                security_evidence=evidence,
            )
            document = json.loads(metadata.read_bytes())
            statement = json.loads(provenance.read_bytes())
            self.assertEqual(document["artifact"], artifact.name)
            self.assertEqual(
                statement["subject"][0]["digest"]["sha256"],
                document["artifact_sha256"],
            )
            self.assertEqual(
                statement["predicate"]["runDetails"]["metadata"],
                {"invocationId": REVISION},
            )
            materials = statement["predicate"]["buildDefinition"][
                "resolvedDependencies"
            ]
            self.assertIn(
                "git+https://gitea.misaka.ai/inator3000/runtime-images#versions.json",
                {material["uri"] for material in materials},
            )
            self.assertIn(
                "git+https://gitea.misaka.ai/inator3000/runtime-images#security/openvex.json",
                {material["uri"] for material in materials},
            )
            self.assertEqual(document["schema"], 2)
            self.assertEqual(
                document["openvex_sha256"], hashlib.sha256(vex.read_bytes()).hexdigest()
            )
            self.assertFalse(
                any("release-evidence" in material["uri"] for material in materials)
            )
            self.assertEqual(len(checksums.read_text().splitlines()), 5)

    def attest_without_openvex(self, root: Path, source: Path, suffix: str) -> Path:
        artifact, _ = self.build(root, source, suffix)
        sbom = self.syft_sbom(root, suffix)
        scan = self.scan(root, sbom, [], openvex=False)
        metadata = root / f"{suffix}.release.json"
        attest(
            artifact=artifact,
            sbom=sbom,
            scan=scan,
            metadata=metadata,
            provenance=root / f"{suffix}.intoto.json",
            checksums=root / f"{suffix}.SHA256SUMS",
            versions=self.versions(root),
            vex=None,
            security_evidence=root / "security-evidence.json",
        )
        return metadata

    def test_runtime_without_backports_releases_without_openvex(self) -> None:
        # K5-P1-2: Python 3.14.8 carries no backports and no OpenVEX, and the
        # signer must still be releasable on it.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source, openvex=False)
            metadata = self.attest_without_openvex(root, source, "no-vex")
            document = json.loads(metadata.read_bytes())
            statement = json.loads((root / "no-vex.intoto.json").read_bytes())
            scan = json.loads((root / "signer-bundle.grype.json").read_bytes())
            self.assertIsNone(document["openvex_sha256"])
            self.assertEqual(
                document["security_evidence_sha256"],
                hashlib.sha256(
                    (root / "security-evidence.json").read_bytes()
                ).hexdigest(),
            )
            self.assertEqual(
                scan["vex"],
                {
                    "declarations": [],
                    "document_id": None,
                    "document_sha256": None,
                    "security_evidence_sha256": document["security_evidence_sha256"],
                    "source_revision": REVISION,
                    "suppressions": [],
                },
            )
            uris = {
                material["uri"]
                for material in statement["predicate"]["buildDefinition"][
                    "resolvedDependencies"
                ]
            }
            self.assertNotIn(
                "git+https://gitea.misaka.ai/inator3000/runtime-images#security/openvex.json",
                uris,
            )

    def test_rootfs_openvex_must_match_the_release_declaration(self) -> None:
        # A rootfs that still ships an OpenVEX the release does not declare
        # would carry suppressions nobody verified.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source, openvex=True)
            artifact, _ = self.build(root, source, "stale-vex")
            sbom = self.syft_sbom(root, "stale-vex")
            scan = self.scan(root, sbom, [], openvex=False)
            with self.assertRaisesRegex(BundleError, "does not declare"):
                attest(
                    artifact=artifact,
                    sbom=sbom,
                    scan=scan,
                    metadata=root / "metadata.json",
                    provenance=root / "provenance.json",
                    checksums=root / "SHA256SUMS",
                    versions=self.versions(root),
                    vex=None,
                    security_evidence=root / "security-evidence.json",
                )

    def test_scan_without_openvex_suppresses_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source, openvex=False)
            _, sbom = self.build(root, source, "no-vex-ignored")
            with self.assertRaisesRegex(BundleError, "undeclared"):
                self.scan(
                    root, sbom, [], ignored_matches=[ignored_match()], openvex=False
                )

    def test_grype_output_without_ignored_matches_is_an_empty_list(self) -> None:
        # Grype leaves ignoredMatches out of its JSON when nothing was ignored,
        # which is every scan without OpenVEX (signer-3.14.8-r13 failed on it).
        for openvex, accepted in ((False, True), (True, False)):
            with (
                self.subTest(openvex=openvex),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                source = root / "source.tar"
                source_tar(source, openvex=openvex)
                _, sbom = self.build(root, source, f"no-ignored-{openvex}")
                raw = root / "raw-grype.json"
                raw.write_text(json.dumps({"matches": []}), encoding="utf-8")
                if openvex:
                    vex, evidence = self.vex_evidence(root)
                else:
                    vex, evidence = None, self.evidence_without_backports(root)
                arguments = dict(
                    raw=raw,
                    output=root / "scan.json",
                    sbom=sbom,
                    scanner_image=GRYPE_IMAGE,
                    database_url=GRYPE_DB_URL,
                    database_sha256=GRYPE_DB_SHA256,
                    database_built=GRYPE_DB_BUILT,
                    database_schema=GRYPE_DB_SCHEMA,
                    vex=vex,
                    security_evidence=evidence,
                    source_revision=REVISION,
                    now=SCANNED_AT,
                )
                if accepted:
                    canonicalize_scan(**arguments)
                    document = json.loads((root / "scan.json").read_bytes())
                    self.assertEqual(document["vex"]["suppressions"], [])
                else:
                    with self.assertRaisesRegex(
                        BundleError, "did not match an ignored vulnerability"
                    ):
                        canonicalize_scan(**arguments)

    def test_backports_without_openvex_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            evidence = root / "security-evidence.json"
            evidence.write_text(json.dumps(security_evidence_document()))
            with self.assertRaisesRegex(BundleError, "backports differ"):
                signer_bundle._validate_security_evidence(
                    evidence.read_bytes(), declarations=[]
                )

    def test_scan_refuses_a_stale_grype_database(self) -> None:
        # K5-P2-1: a pinned database older than a week is blind to every
        # advisory published since; the release gate must not pass on it.
        built = datetime.fromisoformat(GRYPE_DB_BUILT)
        for label, now, accepted in (
            ("fresh", built + timedelta(days=6, hours=23), True),
            ("stale", built + timedelta(days=7, minutes=1), False),
            ("future", built - timedelta(hours=1), False),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.tar"
                source_tar(source)
                _, sbom = self.build(root, source, label)
                if accepted:
                    self.scan(root, sbom, [], now=now)
                else:
                    with self.assertRaisesRegex(BundleError, "Grype database"):
                        self.scan(root, sbom, [], now=now)

    def test_syft_sbom_is_canonical_and_bound_to_the_exact_tool(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = self.syft_sbom(root, "first")
            second = self.syft_sbom(root, "second")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            document = json.loads(first.read_bytes())
            self.assertEqual(
                document["comment"], f"source revision {REVISION}; {SYFT_IMAGE}"
            )
            self.assertEqual(
                document["creationInfo"]["created"], "1970-01-01T00:00:00Z"
            )

    def test_syft_sbom_without_required_package_identity_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "raw.json"
            raw.write_text(
                json.dumps(
                    {
                        "SPDXID": "SPDXRef-DOCUMENT",
                        "creationInfo": {
                            "created": "2026-08-28T19:00:00Z",
                            "creators": ["Tool: syft-1.51.0"],
                        },
                        "dataLicense": "CC0-1.0",
                        "documentNamespace": "https://anchore.invalid/random",
                        "name": "missing-packages",
                        "packages": [],
                        "spdxVersion": "SPDX-2.3",
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(BundleError, "required package PURLs"):
                canonicalize_sbom(
                    raw=raw,
                    output=root / "output.json",
                    source_revision=REVISION,
                    signer_version=VERSION,
                    syft_image=SYFT_IMAGE,
                )

    def test_attestation_rejects_an_sbom_package_version_not_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            artifact, _ = self.build(root, source, "version-mismatch")
            sbom = self.syft_sbom(root, "version-mismatch")
            document = json.loads(sbom.read_bytes())
            for package in document["packages"]:
                if package["name"] == "cryptography":
                    package["versionInfo"] = "9.9.9"
                    package["externalRefs"][0]["referenceLocator"] = (
                        "pkg:pypi/cryptography@9.9.9"
                    )
            sbom.chmod(0o644)
            sbom.write_bytes(signer_bundle.canonical_json(document))
            sbom.chmod(0o444)
            scan = self.scan(root, sbom, [])
            vex, evidence = self.vex_evidence(root)
            with self.assertRaisesRegex(BundleError, "does not match manifest"):
                attest(
                    artifact=artifact,
                    sbom=sbom,
                    scan=scan,
                    metadata=root / "metadata.json",
                    provenance=root / "provenance.json",
                    checksums=root / "SHA256SUMS",
                    versions=self.versions(root),
                    vex=vex,
                    security_evidence=evidence,
                )

    def test_bundle_and_evidence_size_boundaries_are_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            artifact, sbom = self.build(root, source, "limits")
            with tarfile.open(artifact, "r:gz") as archive:
                regular_sizes = [member.size for member in archive if member.isfile()]
            total = sum(regular_sizes)
            largest = max(regular_sizes)
            artifact_size = artifact.stat().st_size
            with (
                mock.patch.object(signer_bundle, "MAX_FILE_BYTES", largest),
                mock.patch.object(signer_bundle, "MAX_TOTAL_BYTES", total),
                mock.patch.object(signer_bundle, "MAX_ARTIFACT_BYTES", artifact_size),
            ):
                verify(artifact)
            with (
                mock.patch.object(signer_bundle, "MAX_FILE_BYTES", largest - 1),
                self.assertRaisesRegex(BundleError, "size limit"),
            ):
                verify(artifact)
            with (
                mock.patch.object(signer_bundle, "MAX_TOTAL_BYTES", total - 1),
                self.assertRaisesRegex(BundleError, "total size limit"),
            ):
                verify(artifact)
            with (
                mock.patch.object(
                    signer_bundle, "MAX_ARTIFACT_BYTES", artifact_size - 1
                ),
                self.assertRaisesRegex(BundleError, "256 MiB"),
            ):
                verify(artifact)

            raw = root / "raw-scan.json"
            raw.write_text(
                json.dumps(
                    {
                        "ignoredMatches": [ignored_match()],
                        "matches": [],
                        "padding": "x" * 4096,
                    }
                ),
                encoding="utf-8",
            )
            vex, evidence = self.vex_evidence(root)
            with mock.patch.object(signer_bundle, "MAX_JSON_BYTES", raw.stat().st_size):
                canonicalize_scan(
                    raw=raw,
                    output=root / "at-limit.json",
                    sbom=sbom,
                    scanner_image=GRYPE_IMAGE,
                    database_url=GRYPE_DB_URL,
                    database_sha256=GRYPE_DB_SHA256,
                    database_built=GRYPE_DB_BUILT,
                    database_schema=GRYPE_DB_SCHEMA,
                    vex=vex,
                    security_evidence=evidence,
                    source_revision=REVISION,
                    now=SCANNED_AT,
                )
            with (
                mock.patch.object(
                    signer_bundle, "MAX_JSON_BYTES", raw.stat().st_size - 1
                ),
                self.assertRaisesRegex(BundleError, "size limit"),
            ):
                canonicalize_scan(
                    raw=raw,
                    output=root / "over-limit.json",
                    sbom=sbom,
                    scanner_image=GRYPE_IMAGE,
                    database_url=GRYPE_DB_URL,
                    database_sha256=GRYPE_DB_SHA256,
                    database_built=GRYPE_DB_BUILT,
                    database_schema=GRYPE_DB_SCHEMA,
                    vex=vex,
                    security_evidence=evidence,
                    source_revision=REVISION,
                    now=SCANNED_AT,
                )

    def test_fixable_high_fixture_requires_a_real_detected_match(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            empty = root / "empty.json"
            empty.write_text('{"matches":[]}', encoding="utf-8")
            with self.assertRaisesRegex(BundleError, "missed"):
                validate_fixable_fixture(empty)
            detected = root / "detected.json"
            detected.write_text(
                json.dumps(
                    {
                        "matches": [
                            {
                                "artifact": {
                                    "name": "log4j-core",
                                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                                    "type": "java-archive",
                                    "version": "2.14.1",
                                },
                                "vulnerability": {
                                    "fix": {
                                        "state": "fixed",
                                        "versions": ["2.17.1"],
                                    },
                                    "id": "CVE-2021-44228",
                                    "namespace": "nvd:cpe",
                                    "severity": "Critical",
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            validate_fixable_fixture(detected)

    def test_attestation_rejects_high_or_critical_scan_matches(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            _, sbom = self.build(root, source, "release")
            with self.assertRaisesRegex(BundleError, "High/Critical"):
                self.scan(
                    root,
                    sbom=sbom,
                    matches=[
                        {
                            "artifact": {
                                "name": "openssl",
                                "type": "deb",
                                "version": "1.0",
                            },
                            "vulnerability": {
                                "fix": {"state": "fixed", "versions": ["1.1"]},
                                "id": "CVE-TEST",
                                "severity": "High",
                            },
                        }
                    ],
                )

    def test_unfixed_high_match_is_recorded_without_blocking_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            _, sbom = self.build(root, source, "unfixed")
            scan = self.scan(
                root,
                sbom,
                [
                    {
                        "artifact": {
                            "name": "openssl",
                            "type": "deb",
                            "version": "1.0",
                        },
                        "vulnerability": {
                            "fix": {"state": "not-fixed", "versions": []},
                            "id": "CVE-UNFIXED",
                            "severity": "High",
                        },
                    }
                ],
            )
            document = json.loads(scan.read_bytes())
            self.assertEqual(
                document["matches"][0]["vulnerability"]["id"], "CVE-UNFIXED"
            )

    def test_openvex_version_must_be_a_positive_integer(self) -> None:
        invalid = vex_document()
        invalid["version"] = True
        with self.assertRaisesRegex(BundleError, "positive integer"):
            signer_bundle._validate_openvex(json.dumps(invalid).encode())

    def test_vex_suppression_requires_exact_scoped_fixed_match(self) -> None:
        cases: list[tuple[str, list[dict[str, object]], str]] = []
        mismatched = ignored_match(product="pkg:generic/python@3.14.5")
        cases.append(("mismatched product", [mismatched], "undeclared"))
        outside = ignored_match()
        assert isinstance(outside["artifact"], dict)
        outside["artifact"]["locations"] = [{"path": "/opt/python"}]
        cases.append(("outside runtime", [outside], "outside /usr/local"))
        duplicate = ignored_match()
        cases.append(("duplicate", [duplicate, duplicate.copy()], "multiple ignored"))
        for label, ignored, expected in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.tar"
                source_tar(source)
                _, sbom = self.build(root, source, label.replace(" ", "-"))
                with self.assertRaisesRegex(BundleError, expected):
                    self.scan(root, sbom, [], ignored_matches=ignored)

    def test_vex_suppression_accepts_actual_locationless_python_match(self) -> None:
        for shape in ("missing", "empty"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.tar"
                source_tar(source)
                _, sbom = self.build(root, source, f"locationless-python-{shape}")
                actual = ignored_match()
                artifact = actual["artifact"]
                assert isinstance(artifact, dict)
                if shape == "missing":
                    artifact.pop("locations")
                else:
                    artifact["locations"] = []

                scan = self.scan(root, sbom, [], ignored_matches=[actual])

                document = json.loads(scan.read_bytes())
                suppression = document["vex"]["suppressions"][0]
                self.assertEqual(suppression["locations"], [])
                self.assertEqual(
                    suppression["artifact"],
                    {
                        "name": "python",
                        "purl": "pkg:generic/python@3.14.6",
                        "type": "binary",
                        "version": "3.14.6",
                    },
                )

    def test_locationless_suppression_requires_exact_python_identity(self) -> None:
        cases = {
            "name": "python-shadow",
            "version": "3.14.5",
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                raw = ignored_match()
                artifact = raw["artifact"]
                assert isinstance(artifact, dict)
                artifact["locations"] = []
                artifact[field] = value
                with self.assertRaisesRegex(BundleError, "trusted artifact location"):
                    signer_bundle._canonical_suppression(
                        raw,
                        index=0,
                        declarations={(VEX_CVE, "pkg:generic/python@3.14.6")},
                    )

    def test_attestation_checks_patched_bytes_in_normalized_rootfs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source, patched_payload=b"tampered patched module")
            artifact, _ = self.build(root, source, "tampered-backport")
            sbom = self.syft_sbom(root, "tampered-backport")
            scan = self.scan(root, sbom, [])
            vex, evidence = self.vex_evidence(root)
            with self.assertRaisesRegex(BundleError, "lacks patched bytes"):
                attest(
                    artifact=artifact,
                    sbom=sbom,
                    scan=scan,
                    metadata=root / "metadata.json",
                    provenance=root / "provenance.json",
                    checksums=root / "SHA256SUMS",
                    versions=self.versions(root),
                    vex=vex,
                    security_evidence=evidence,
                )

    def test_blocking_diagnostics_do_not_echo_untrusted_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.tar"
            source_tar(source)
            _, sbom = self.build(root, source, "blocked-diagnostics")
            diagnostic = io.StringIO()
            with (
                redirect_stdout(diagnostic),
                self.assertRaisesRegex(BundleError, "High/Critical"),
            ):
                self.scan(
                    root,
                    sbom,
                    [
                        {
                            "artifact": {
                                "name": "unsafe-package",
                                "purl": "pkg:pypi/unsafe-package@1.0",
                                "type": "python",
                                "version": "1.0",
                                "secret": "must-not-be-logged",
                            },
                            "vulnerability": {
                                "fix": {"state": "fixed", "versions": ["1.1"]},
                                "id": "CVE-2026-99999",
                                "namespace": "nvd:cpe",
                                "severity": "Critical",
                            },
                        }
                    ],
                )
            output = diagnostic.getvalue()
            self.assertIn('"classification":"blocked-fixable-high-critical"', output)
            self.assertIn('"vulnerability":"CVE-2026-99999"', output)
            self.assertNotIn("must-not-be-logged", output)


if __name__ == "__main__":
    unittest.main()
