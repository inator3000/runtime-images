#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import os
import re
import ssl
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, Self

HOST = "gitea.misaka.ai"
OWNER = "inator3000"
PACKAGE = "signer-bundle"
RELEASE_EVIDENCE_PACKAGE = "release-evidence"
RELEASE_EVIDENCE_NAME = "release-evidence.json"
SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$")

ROOTFS_NAME = "inator-signer-rootfs.tar.gz"
JSON_NAMES = frozenset(
    {
        "inator-signer-rootfs.spdx.json",
        "inator-signer-rootfs.grype.json",
        "inator-signer-rootfs.intoto.json",
        "inator-signer-rootfs.release.json",
    }
)
CHECKSUMS_NAME = "SHA256SUMS"
EXPECTED_FILES = frozenset({ROOTFS_NAME, CHECKSUMS_NAME, *JSON_NAMES})

ROOTFS_MAX_BYTES = 256 * 1024 * 1024
JSON_MAX_BYTES = 64 * 1024 * 1024
CHECKSUMS_MAX_BYTES = 64 * 1024
RELEASE_EVIDENCE_MAX_BYTES = 4 * 1024 * 1024
MAX_AGGREGATE_BYTES = 512 * 1024 * 1024
COPY_CHUNK_BYTES = 1024 * 1024


class PublishError(RuntimeError):
    """An immutable generic package could not be safely published."""


@dataclass(frozen=True)
class Response:
    status: int
    body: BinaryIO


def _size_limit(name: str) -> int:
    if name == ROOTFS_NAME:
        return ROOTFS_MAX_BYTES
    if name in JSON_NAMES:
        return JSON_MAX_BYTES
    if name == CHECKSUMS_NAME:
        return CHECKSUMS_MAX_BYTES
    raise PublishError(f"unexpected signer bundle file: {name}")


@dataclass
class PinnedFile:
    path: Path
    name: str
    fd: int
    identity: tuple[int, int, int, int, int, int, int]
    sha256: str
    size: int
    max_size: int

    @classmethod
    def open(cls, path: Path, *, max_size: int | None = None) -> Self:
        limit = _size_limit(path.name) if max_size is None else max_size
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise PublishError(
                f"publication input cannot be opened safely: {path.name}"
            ) from exc
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise PublishError(
                    f"publication input is not a single-link regular file: {path.name}"
                )
            if metadata.st_size < 0 or metadata.st_size > limit:
                raise PublishError(f"publication input exceeds size limit: {path.name}")
            identity = cls._identity(metadata)
            digest = hashlib.sha256()
            size = 0
            while chunk := os.read(fd, COPY_CHUNK_BYTES):
                size += len(chunk)
                if size > limit:
                    raise PublishError(
                        f"publication input exceeds size limit: {path.name}"
                    )
                digest.update(chunk)
            if size != metadata.st_size:
                raise PublishError(
                    f"publication input changed size while reading: {path.name}"
                )
            pinned = cls(
                path=path,
                name=path.name,
                fd=fd,
                identity=identity,
                sha256=digest.hexdigest(),
                size=size,
                max_size=limit,
            )
            pinned.assert_unchanged()
            return pinned
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )

    def assert_unchanged(self) -> None:
        if self._identity(os.fstat(self.fd)) != self.identity:
            raise PublishError(f"publication input changed after pinning: {self.name}")

    def rewind(self) -> None:
        self.assert_unchanged()
        os.lseek(self.fd, 0, os.SEEK_SET)

    def stream(self) -> BinaryIO:
        self.rewind()
        return os.fdopen(os.dup(self.fd), "rb", closefd=True)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


class Transport(Protocol):
    def request(
        self, method: str, path: str, *, source: PinnedFile | None = None
    ) -> Response: ...


class HttpsTransport:
    def __init__(self, *, username: str, password: str) -> None:
        if not username or not password:
            raise PublishError("package credentials are required")
        if ":" in username or any(mark in username + password for mark in "\r\n"):
            raise PublishError("package credentials contain unsupported characters")
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self._authorization = f"Basic {token}"
        self._context = ssl.create_default_context()

    def request(
        self, method: str, path: str, *, source: PinnedFile | None = None
    ) -> Response:
        connection = http.client.HTTPSConnection(
            HOST, context=self._context, timeout=120
        )
        headers = {"Authorization": self._authorization}
        body: BinaryIO | None = None
        if source is not None:
            body = source.stream()
            headers["Content-Length"] = str(source.size)
            headers["Content-Type"] = "application/octet-stream"
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
        except Exception:
            connection.close()
            raise
        finally:
            if body is not None:
                body.close()
        return _HttpResponse(response, connection)


class _HttpResponse:
    def __init__(
        self,
        response: http.client.HTTPResponse,
        connection: http.client.HTTPSConnection,
    ) -> None:
        self.status = response.status
        self.body = _ClosingBody(response, connection)


class _ClosingBody:
    def __init__(
        self,
        response: http.client.HTTPResponse,
        connection: http.client.HTTPSConnection,
    ) -> None:
        self._response = response
        self._connection = connection

    def read(self, amount: int = -1) -> bytes:
        return self._response.read(amount)

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _write_all(fd: int, payload: bytes) -> None:
    remaining = memoryview(payload)
    while remaining:
        written = os.write(fd, remaining)
        if written <= 0:
            raise PublishError("snapshot write made no progress")
        remaining = remaining[written:]


def _snapshot(source: PinnedFile, *, directory: Path) -> PinnedFile:
    """Copy one already-pinned input into a private read-only publication snapshot."""

    destination = directory / source.name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    source.rewind()
    try:
        destination_fd = os.open(destination, flags, 0o600)
    except OSError as exc:
        raise PublishError(f"cannot create private snapshot: {source.name}") from exc
    digest = hashlib.sha256()
    size = 0
    try:
        while chunk := os.read(source.fd, COPY_CHUNK_BYTES):
            size += len(chunk)
            if size > source.max_size:
                raise PublishError(
                    f"publication input exceeds size limit: {source.name}"
                )
            digest.update(chunk)
            _write_all(destination_fd, chunk)
        os.fsync(destination_fd)
        source.assert_unchanged()
        if size != source.size or digest.hexdigest() != source.sha256:
            raise PublishError(
                f"publication input changed while snapshotting: {source.name}"
            )
        os.fchmod(destination_fd, 0o400)
    except Exception:
        os.close(destination_fd)
        try:
            destination.unlink()
        except FileNotFoundError:
            pass
        raise
    os.close(destination_fd)

    snapshot = PinnedFile.open(destination, max_size=source.max_size)
    if snapshot.size != source.size or snapshot.sha256 != source.sha256:
        snapshot.close()
        raise PublishError(f"private snapshot does not match source: {source.name}")
    try:
        destination.unlink()
    except OSError as exc:
        snapshot.close()
        raise PublishError(f"cannot detach private snapshot: {source.name}") from exc
    detached_metadata = os.fstat(snapshot.fd)
    if detached_metadata.st_nlink != 0:
        snapshot.close()
        raise PublishError(f"private snapshot remains path-addressable: {source.name}")
    snapshot.identity = PinnedFile._identity(detached_metadata)
    snapshot.assert_unchanged()
    return snapshot


def _remote_identity(
    response: Response, *, name: str, max_size: int
) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        while chunk := response.body.read(COPY_CHUNK_BYTES):
            size += len(chunk)
            if size > max_size:
                raise PublishError(f"remote package file exceeds size limit: {name}")
            digest.update(chunk)
    finally:
        response.body.close()
    return digest.hexdigest(), size


def _package_path(package: str, version: str, name: str) -> str:
    return f"/api/packages/{OWNER}/generic/{package}/{version}/{name}"


def _path(version: str, name: str) -> str:
    return _package_path(PACKAGE, version, name)


def _check_remote(
    transport: Transport,
    *,
    version: str,
    source: PinnedFile,
    expected: tuple[str, int],
    package: str = PACKAGE,
) -> bool:
    response = transport.request("GET", _package_path(package, version, source.name))
    if response.status == 404:
        response.body.close()
        return False
    if response.status != 200:
        response.body.close()
        raise PublishError(
            f"package lookup failed closed for {source.name}: HTTP {response.status}"
        )
    actual = _remote_identity(response, name=source.name, max_size=source.max_size)
    if actual != expected:
        raise PublishError(
            f"immutable package file already exists with different bytes: {source.name}"
        )
    return True


def _validated_paths(files: list[Path]) -> list[Path]:
    by_name: dict[str, Path] = {}
    for source in files:
        if not SAFE_COMPONENT.fullmatch(source.name) or source.name in by_name:
            raise PublishError("signer bundle filenames must be unique safe components")
        by_name[source.name] = source
    actual = set(by_name)
    if actual != EXPECTED_FILES:
        missing = ", ".join(sorted(EXPECTED_FILES - actual)) or "none"
        unexpected = ", ".join(sorted(actual - EXPECTED_FILES)) or "none"
        raise PublishError(
            "signer bundle must contain the exact six-file set "
            f"(missing: {missing}; unexpected: {unexpected})"
        )
    payload_names = sorted(EXPECTED_FILES - {CHECKSUMS_NAME})
    return [*(by_name[name] for name in payload_names), by_name[CHECKSUMS_NAME]]


def publish_files(
    *,
    version: str,
    files: list[Path],
    transport: Transport,
    preflight: bool = False,
) -> dict[str, str]:
    if not SAFE_COMPONENT.fullmatch(version):
        raise PublishError("signer bundle version is invalid")
    paths = _validated_paths(files)
    sources: list[PinnedFile] = []
    snapshots: list[PinnedFile] = []
    try:
        for path in paths:
            sources.append(PinnedFile.open(path))
        aggregate_size = sum(source.size for source in sources)
        if aggregate_size > MAX_AGGREGATE_BYTES:
            raise PublishError("signer bundle exceeds aggregate size limit")

        # Every input is snapshotted before the first operation involving the remote
        # package service. Source paths may change after this point without changing
        # the bytes that are uploaded.
        with tempfile.TemporaryDirectory(prefix="inator-signer-publish-") as temporary:
            snapshot_root = Path(temporary)
            os.chmod(snapshot_root, 0o700)
            for source in sources:
                snapshots.append(_snapshot(source, directory=snapshot_root))

            existing = {
                snapshot.name: _check_remote(
                    transport,
                    version=version,
                    source=snapshot,
                    expected=(snapshot.sha256, snapshot.size),
                )
                for snapshot in snapshots
            }
            if preflight:
                return {snapshot.name: snapshot.sha256 for snapshot in snapshots}
            for snapshot in snapshots:
                snapshot.assert_unchanged()
                if existing[snapshot.name]:
                    continue
                response = transport.request(
                    "PUT", _path(version, snapshot.name), source=snapshot
                )
                status = response.status
                response.body.close()
                snapshot.assert_unchanged()
                if status not in {201, 409}:
                    raise PublishError(
                        f"package upload failed for {snapshot.name}: HTTP {status}"
                    )
                if not _check_remote(
                    transport,
                    version=version,
                    source=snapshot,
                    expected=(snapshot.sha256, snapshot.size),
                ):
                    raise PublishError(
                        f"published package file disappeared: {snapshot.name}"
                    )
            return {snapshot.name: snapshot.sha256 for snapshot in snapshots}
    finally:
        for snapshot in snapshots:
            snapshot.close()
        for source in sources:
            source.close()


def publish_release_evidence(
    *,
    version: str,
    path: Path,
    transport: Transport,
    preflight: bool = False,
) -> str:
    if not SAFE_COMPONENT.fullmatch(version):
        raise PublishError("release evidence version is invalid")
    if path.name != RELEASE_EVIDENCE_NAME:
        raise PublishError("release evidence filename is invalid")
    source: PinnedFile | None = None
    snapshot: PinnedFile | None = None
    try:
        source = PinnedFile.open(path, max_size=RELEASE_EVIDENCE_MAX_BYTES)
        with tempfile.TemporaryDirectory(
            prefix="inator-release-evidence-"
        ) as temporary:
            snapshot_root = Path(temporary)
            os.chmod(snapshot_root, 0o700)
            snapshot = _snapshot(source, directory=snapshot_root)
            existing = _check_remote(
                transport,
                version=version,
                source=snapshot,
                expected=(snapshot.sha256, snapshot.size),
                package=RELEASE_EVIDENCE_PACKAGE,
            )
            if preflight or existing:
                return snapshot.sha256
            response = transport.request(
                "PUT",
                _package_path(RELEASE_EVIDENCE_PACKAGE, version, RELEASE_EVIDENCE_NAME),
                source=snapshot,
            )
            status = response.status
            response.body.close()
            snapshot.assert_unchanged()
            if status not in {201, 409}:
                raise PublishError(f"release evidence upload failed: HTTP {status}")
            if not _check_remote(
                transport,
                version=version,
                source=snapshot,
                expected=(snapshot.sha256, snapshot.size),
                package=RELEASE_EVIDENCE_PACKAGE,
            ):
                raise PublishError("published release evidence disappeared")
            return snapshot.sha256
    finally:
        if snapshot is not None:
            snapshot.close()
        if source is not None:
            source.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="validate every remote filename without uploading missing files",
    )
    parser.add_argument(
        "--release-evidence",
        action="store_true",
        help="publish one release-evidence.json in the separate evidence package",
    )
    parser.add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        transport = HttpsTransport(
            username=os.environ.get("GITEA_PACKAGE_USER", ""),
            password=os.environ.get("GITEA_PACKAGE_PASSWORD", ""),
        )
        if args.release_evidence:
            if len(args.files) != 1:
                raise PublishError("release evidence requires exactly one file")
            digest = publish_release_evidence(
                version=args.version,
                path=args.files[0],
                preflight=args.preflight,
                transport=transport,
            )
            digests = {RELEASE_EVIDENCE_NAME: digest}
        else:
            digests = publish_files(
                version=args.version,
                files=args.files,
                preflight=args.preflight,
                transport=transport,
            )
    except (OSError, PublishError) as exc:
        raise SystemExit(f"publish-signer-bundle: {exc}") from exc
    for name, digest in sorted(digests.items()):
        print(f"{digest}  {name}")


if __name__ == "__main__":
    main()
