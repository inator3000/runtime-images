from __future__ import annotations

import hashlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.publish_signer_bundle as publisher
from scripts.publish_signer_bundle import PinnedFile, PublishError, Response

BUNDLE_BYTES = {
    publisher.ROOTFS_NAME: b"immutable-rootfs",
    "inator-signer-rootfs.spdx.json": b'{"spdx":1}',
    "inator-signer-rootfs.grype.json": b'{"grype":1}',
    "inator-signer-rootfs.intoto.json": b'{"intoto":1}',
    "inator-signer-rootfs.release.json": b'{"release":1}',
    publisher.CHECKSUMS_NAME: b"0" * 64 + b"  inator-signer-rootfs.tar.gz\n",
}


def make_bundle(root: Path) -> list[Path]:
    paths: list[Path] = []
    for name, payload in BUNDLE_BYTES.items():
        path = root / name
        path.write_bytes(payload)
        paths.append(path)
    return paths


class FakeTransport:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.put_status = 201
        self.put_calls = 0
        self.put_names: list[str] = []
        self.request_calls = 0
        self.snapshot_observations: list[tuple[Path, bool, int, int]] = []

    def request(
        self, method: str, path: str, *, source: PinnedFile | None = None
    ) -> Response:
        self.request_calls += 1
        if method == "GET":
            payload = self.files.get(path)
            return Response(
                status=200 if payload is not None else 404,
                body=io.BytesIO(payload or b""),
            )
        if method != "PUT" or source is None:
            raise AssertionError("unexpected fake request")
        self.put_calls += 1
        self.put_names.append(path.rsplit("/", 1)[-1])
        metadata = os.fstat(source.fd)
        self.snapshot_observations.append(
            (
                source.path,
                source.path.exists(),
                stat.S_IMODE(metadata.st_mode),
                source.path.parent.stat().st_mode,
            )
        )
        if self.put_status == 201:
            with source.stream() as payload:
                self.files[path] = payload.read()
        return Response(status=self.put_status, body=io.BytesIO())


def remote_payloads(transport: FakeTransport) -> dict[str, bytes]:
    return {
        path.rsplit("/", 1)[-1]: payload for path, payload in transport.files.items()
    }


class PublishSignerBundleTests(unittest.TestCase):
    def test_release_evidence_uses_a_separate_single_file_package(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / publisher.RELEASE_EVIDENCE_NAME
            path.write_bytes(b'{"schema":1}\n')
            transport = FakeTransport()
            digest = publisher.publish_release_evidence(
                version="signer-3.14.6-r2",
                path=path,
                transport=transport,
            )
            expected_path = publisher._package_path(
                publisher.RELEASE_EVIDENCE_PACKAGE,
                "signer-3.14.6-r2",
                publisher.RELEASE_EVIDENCE_NAME,
            )
            self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(transport.files, {expected_path: path.read_bytes()})

    def test_exact_six_files_are_snapshotted_published_and_reread(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = make_bundle(root)
            transport = FakeTransport()
            result = publisher.publish_files(
                version="3.14.6-agent-kit0.2.0-r2",
                files=paths,
                transport=transport,
            )

            self.assertEqual(set(result), publisher.EXPECTED_FILES)
            self.assertEqual(transport.put_calls, 6)
            self.assertEqual(transport.put_names[-1], publisher.CHECKSUMS_NAME)
            self.assertEqual(remote_payloads(transport), BUNDLE_BYTES)
            original_paths = set(paths)
            for (
                snapshot,
                path_exists,
                mode,
                parent_mode,
            ) in transport.snapshot_observations:
                self.assertNotIn(snapshot, original_paths)
                self.assertFalse(path_exists)
                self.assertEqual(mode, 0o400)
                self.assertEqual(stat.S_IMODE(parent_mode), 0o700)

    def test_identical_remote_bundle_makes_publication_resumable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            transport = FakeTransport()
            version = "3.14.6-agent-kit0.2.0-r2"
            for name, payload in BUNDLE_BYTES.items():
                transport.files[publisher._path(version, name)] = payload

            publisher.publish_files(
                version=version,
                files=paths,
                transport=transport,
            )
            self.assertEqual(transport.put_calls, 0)

    def test_preflight_rejects_conflicts_without_uploading_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            version = "3.14.6-agent-kit0.2.0-r2"

            clean = FakeTransport()
            result = publisher.publish_files(
                version=version,
                files=paths,
                transport=clean,
                preflight=True,
            )
            self.assertEqual(set(result), publisher.EXPECTED_FILES)
            self.assertEqual(clean.put_calls, 0)
            self.assertEqual(clean.request_calls, 6)

            conflict = FakeTransport()
            conflict.files[
                publisher._path(version, "inator-signer-rootfs.release.json")
            ] = b"different"
            with self.assertRaisesRegex(PublishError, "different bytes"):
                publisher.publish_files(
                    version=version,
                    files=paths,
                    transport=conflict,
                    preflight=True,
                )
            self.assertEqual(conflict.put_calls, 0)

    def test_conflicting_remote_file_fails_before_any_upload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            transport = FakeTransport()
            version = "3.14.6-agent-kit0.2.0-r2"
            transport.files[
                publisher._path(version, "inator-signer-rootfs.grype.json")
            ] = b"different"

            with self.assertRaisesRegex(PublishError, "different bytes"):
                publisher.publish_files(
                    version=version,
                    files=paths,
                    transport=transport,
                )
            self.assertEqual(transport.put_calls, 0)

    def test_concurrent_conflict_is_accepted_only_when_bytes_match(self) -> None:
        class ConcurrentTransport(FakeTransport):
            def request(
                self, method: str, path: str, *, source: PinnedFile | None = None
            ) -> Response:
                if method == "PUT" and source is not None:
                    self.request_calls += 1
                    self.put_calls += 1
                    with source.stream() as payload:
                        self.files[path] = payload.read()
                    return Response(status=409, body=io.BytesIO())
                return super().request(method, path, source=source)

        with tempfile.TemporaryDirectory() as temporary:
            transport = ConcurrentTransport()
            publisher.publish_files(
                version="3.14.6-agent-kit0.2.0-r2",
                files=make_bundle(Path(temporary)),
                transport=transport,
            )
            self.assertEqual(transport.put_calls, 6)
            self.assertEqual(remote_payloads(transport), BUNDLE_BYTES)

    def test_missing_extra_duplicate_and_unsafe_inputs_are_rejected_offline(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = make_bundle(root)
            cases: list[list[Path]] = [paths[:-1]]
            extra = root / "unexpected.json"
            extra.write_bytes(b"{}")
            cases.append([*paths, extra])
            duplicate_root = root / "duplicate"
            duplicate_root.mkdir()
            duplicate = duplicate_root / paths[0].name
            duplicate.write_bytes(b"duplicate")
            cases.append([*paths, duplicate])

            for files in cases:
                with self.subTest(files=[path.name for path in files]):
                    transport = FakeTransport()
                    with self.assertRaises(PublishError):
                        publisher.publish_files(
                            version="1.0.0", files=files, transport=transport
                        )
                    self.assertEqual(transport.request_calls, 0)

            transport = FakeTransport()
            with self.assertRaisesRegex(PublishError, "version is invalid"):
                publisher.publish_files(
                    version="../unsafe", files=paths, transport=transport
                )
            self.assertEqual(transport.request_calls, 0)

    def test_each_file_class_limit_is_enforced_before_remote_access(self) -> None:
        cases = (
            ("ROOTFS_MAX_BYTES", publisher.ROOTFS_NAME),
            ("JSON_MAX_BYTES", "inator-signer-rootfs.spdx.json"),
            ("CHECKSUMS_MAX_BYTES", publisher.CHECKSUMS_NAME),
        )
        for constant, filename in cases:
            with (
                self.subTest(filename=filename),
                tempfile.TemporaryDirectory() as temporary,
            ):
                paths = make_bundle(Path(temporary))
                transport = FakeTransport()
                with (
                    mock.patch.object(
                        publisher, constant, len(BUNDLE_BYTES[filename]) - 1
                    ),
                    self.assertRaisesRegex(PublishError, "exceeds size limit"),
                ):
                    publisher.publish_files(
                        version="1.0.0", files=paths, transport=transport
                    )
                self.assertEqual(transport.request_calls, 0)

    def test_aggregate_limit_is_enforced_before_snapshot_or_remote_access(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            transport = FakeTransport()
            aggregate = sum(len(payload) for payload in BUNDLE_BYTES.values())
            with (
                mock.patch.object(publisher, "MAX_AGGREGATE_BYTES", aggregate - 1),
                self.assertRaisesRegex(PublishError, "aggregate size limit"),
            ):
                publisher.publish_files(
                    version="1.0.0", files=paths, transport=transport
                )
            self.assertEqual(transport.request_calls, 0)

    def test_path_replacement_after_snapshot_cannot_change_uploaded_bytes(self) -> None:
        class ReplacingTransport(FakeTransport):
            def __init__(self, paths: list[Path]) -> None:
                super().__init__()
                self.paths = paths
                self.replaced = False

            def request(
                self, method: str, path: str, *, source: PinnedFile | None = None
            ) -> Response:
                if method == "GET" and not self.replaced:
                    self.replaced = True
                    for original in self.paths:
                        replacement = original.with_name(original.name + ".replacement")
                        replacement.write_bytes(b"attacker-replacement")
                        os.replace(replacement, original)
                return super().request(method, path, source=source)

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            transport = ReplacingTransport(paths)
            publisher.publish_files(version="1.0.0", files=paths, transport=transport)
            self.assertEqual(remote_payloads(transport), BUNDLE_BYTES)
            self.assertTrue(
                all(path.read_bytes() == b"attacker-replacement" for path in paths)
            )

    def test_in_place_mutation_after_snapshot_cannot_change_uploaded_bytes(
        self,
    ) -> None:
        class MutatingTransport(FakeTransport):
            def __init__(self, paths: list[Path]) -> None:
                super().__init__()
                self.paths = paths
                self.mutated = False

            def request(
                self, method: str, path: str, *, source: PinnedFile | None = None
            ) -> Response:
                if method == "GET" and not self.mutated:
                    self.mutated = True
                    for original in self.paths:
                        original.write_bytes(b"x" * len(original.read_bytes()))
                return super().request(method, path, source=source)

        with tempfile.TemporaryDirectory() as temporary:
            paths = make_bundle(Path(temporary))
            transport = MutatingTransport(paths)
            publisher.publish_files(version="1.0.0", files=paths, transport=transport)
            self.assertEqual(remote_payloads(transport), BUNDLE_BYTES)


if __name__ == "__main__":
    unittest.main()
