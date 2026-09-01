#!/usr/bin/env python3

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
from dataclasses import dataclass
from email.parser import BytesParser
from itertools import pairwise
from pathlib import Path, PurePosixPath
from typing import BinaryIO

MAX_ENTRIES = 100_000
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_IDENTITY_BYTES = 16 * 1024
EXCLUDED_ROOTS = {"dev", "proc", "run", "sys", "tmp"}
NONSEMANTIC_PREFIXES = {("var", "log")}
FORBIDDEN_PATHS = {"var/cache/ldconfig/aux-cache"}
MANIFEST_PATH = "usr/share/inator3000/signer-runtime/rootfs-manifest.json"
IDENTITY_PATH = "usr/share/inator3000/signer-runtime/bundle-identity.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
GRYPE_IMAGE = re.compile(r"^anchore/grype:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$")
SYFT_IMAGE = re.compile(r"^anchore/syft:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$")
HTTPS_URL = re.compile(r"^https://[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$")


class BundleError(RuntimeError):
    """The signer rootfs or its release evidence is unsafe."""


@dataclass(frozen=True)
class Entry:
    path: str
    kind: str
    mode: int
    size: int = 0
    sha256: str = ""
    target: str = ""
    source: tarfile.TarInfo | None = None
    payload: bytes | None = None

    def manifest(self) -> dict[str, object]:
        result: dict[str, object] = {
            "mode": f"{self.mode:04o}",
            "path": self.path,
            "type": self.kind,
        }
        if self.kind == "file":
            result.update(sha256=self.sha256, size=self.size)
        elif self.kind == "symlink":
            result["target"] = self.target
        return result


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _read_bounded(path: Path, *, limit: int, name: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise BundleError(f"{name} is not a regular file")
    size = path.stat().st_size
    if size < 1 or size > limit:
        raise BundleError(f"{name} exceeds its size limit")
    with path.open("rb") as source:
        payload = source.read(limit + 1)
    if len(payload) != size or len(payload) > limit:
        raise BundleError(f"{name} changed size while reading")
    return payload


def _safe_path(value: str) -> str:
    if (
        not value
        or value.startswith("/")
        or "\\" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise BundleError(f"unsafe archive path: {value!r}")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise BundleError(f"unsafe archive path: {value!r}")
    return "/".join(parts)


def _has_prefix(path: str, prefixes: set[tuple[str, ...]]) -> bool:
    parts = PurePosixPath(path).parts
    return any(parts[: len(prefix)] == prefix for prefix in prefixes)


def _safe_symlink(path: str, target: str) -> str:
    if (
        not target
        or "\\" in target
        or any(ord(character) < 32 or ord(character) == 127 for character in target)
    ):
        raise BundleError(f"unsafe symlink target for {path}")
    parts: list[str] = (
        [] if target.startswith("/") else list(PurePosixPath(path).parent.parts)
    )
    for part in PurePosixPath(target.lstrip("/")).parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                raise BundleError(f"symlink escapes rootfs: {path} -> {target}")
            parts.pop()
        else:
            parts.append(part)
    if not parts:
        raise BundleError(f"symlink resolves to rootfs root: {path} -> {target}")
    return target


def _regular_mode(mode: int) -> int:
    return 0o555 if mode & 0o111 else 0o444


def _read_member(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    if member.size < 0 or member.size > MAX_FILE_BYTES:
        raise BundleError(f"file is outside size limit: {member.name}")
    source = archive.extractfile(member)
    if source is None:
        raise BundleError(f"archive file has no readable payload: {member.name}")
    payload = source.read(MAX_FILE_BYTES + 1)
    if (not member.islnk() and len(payload) != member.size) or len(
        payload
    ) > MAX_FILE_BYTES:
        raise BundleError(f"archive file changed size while reading: {member.name}")
    return payload


def _collect(
    archive: tarfile.TarFile, *, include_nonsemantic: bool = False
) -> tuple[dict[str, Entry], int]:
    entries: dict[str, Entry] = {}
    total = 0
    for member in archive:
        path = _safe_path(member.name.rstrip("/"))
        if path in FORBIDDEN_PATHS:
            raise BundleError(f"generated runtime cache is present: {path}")
        if (
            path == ".dockerenv"
            or PurePosixPath(path).parts[0] in EXCLUDED_ROOTS
            or (not include_nonsemantic and _has_prefix(path, NONSEMANTIC_PREFIXES))
        ):
            continue
        if path in entries or path in {MANIFEST_PATH, IDENTITY_PATH}:
            raise BundleError(f"duplicate or reserved archive path: {path}")
        if len(entries) >= MAX_ENTRIES:
            raise BundleError("rootfs archive has too many entries")
        if member.isdir():
            entry = Entry(path=path, kind="directory", mode=0o555, source=member)
        elif member.isfile():
            payload = _read_member(archive, member)
            total += len(payload)
            if total > MAX_TOTAL_BYTES:
                raise BundleError("rootfs archive exceeds total size limit")
            entry = Entry(
                path=path,
                kind="file",
                mode=_regular_mode(member.mode),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                source=member,
            )
        elif member.islnk():
            target = _safe_path(member.linkname.rstrip("/"))
            if target == path:
                raise BundleError(f"self-referential rootfs hardlink: {path}")
            payload = _read_member(archive, member)
            total += len(payload)
            if total > MAX_TOTAL_BYTES:
                raise BundleError("rootfs archive exceeds total size limit")
            # Moby preserves multi-link inodes from the base image as tar hard
            # links. The standalone contract has no hard-link extraction
            # primitive, so emit each safe, readable link as an independent
            # regular file.
            entry = Entry(
                path=path,
                kind="file",
                mode=_regular_mode(member.mode),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                source=member,
            )
        elif member.issym():
            entry = Entry(
                path=path,
                kind="symlink",
                mode=0o777,
                target=_safe_symlink(path, member.linkname),
                source=member,
            )
        else:
            raise BundleError(f"unsupported rootfs node: {path}")
        entries[path] = entry
    _complete_directories(entries)
    _validate_tree(entries)
    return entries, total


def _complete_directories(entries: dict[str, Entry]) -> None:
    missing: set[str] = set()
    for path in entries:
        for parent in PurePosixPath(path).parents:
            if parent == PurePosixPath("."):
                continue
            relative = parent.as_posix()
            owner = entries.get(relative)
            if owner is not None and owner.kind != "directory":
                raise BundleError(f"rootfs entry has a non-directory ancestor: {path}")
            if owner is None:
                missing.add(relative)
    for path in sorted(missing):
        entries[path] = Entry(path=path, kind="directory", mode=0o555)


def _validate_tree(entries: dict[str, Entry]) -> None:
    for path in entries:
        for parent in PurePosixPath(path).parents:
            if parent == PurePosixPath("."):
                continue
            owner = entries.get(parent.as_posix())
            if owner is None:
                raise BundleError(f"rootfs entry has an unlisted ancestor: {path}")
            if owner.kind != "directory":
                raise BundleError(f"rootfs entry has a non-directory ancestor: {path}")


def _identity(
    *, source_revision: str, signer_version: str, agent_kit_revision: str
) -> bytes:
    if not COMMIT.fullmatch(source_revision) or not COMMIT.fullmatch(
        agent_kit_revision
    ):
        raise BundleError("bundle revisions must be full lowercase commit SHAs")
    if not SAFE_VERSION.fullmatch(signer_version):
        raise BundleError("bundle signer version is unsafe")
    return canonical_json(
        {
            "agent_kit_revision": agent_kit_revision,
            "runtime_id": "inator-standalone-signer-v1",
            "schema": 1,
            "signer_version": signer_version,
            "source_revision": source_revision,
        }
    )


def _virtual_file(path: str, payload: bytes) -> Entry:
    return Entry(
        path=path,
        kind="file",
        mode=0o444,
        size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        payload=payload,
    )


def _tar_info(entry: Entry) -> tarfile.TarInfo:
    info = tarfile.TarInfo(entry.path)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.mode = entry.mode
    info.pax_headers = {}
    if entry.kind == "directory":
        info.type = tarfile.DIRTYPE
        info.size = 0
    elif entry.kind == "symlink":
        info.type = tarfile.SYMTYPE
        info.linkname = entry.target
        info.size = 0
    else:
        info.type = tarfile.REGTYPE
        info.size = entry.size
    return info


def _payload(archive: tarfile.TarFile, entry: Entry) -> BinaryIO:
    if entry.payload is not None:
        return io.BytesIO(entry.payload)
    assert entry.source is not None
    payload = _read_member(archive, entry.source)
    if hashlib.sha256(payload).hexdigest() != entry.sha256:
        raise BundleError(f"rootfs member changed between passes: {entry.path}")
    return io.BytesIO(payload)


def _metadata_payload(
    archive: tarfile.TarFile, entries: dict[str, Entry], path: str
) -> bytes | None:
    entry = entries.get(path)
    if entry is None or entry.kind != "file":
        return None
    return _payload(archive, entry).read()


def _spdx(
    archive: tarfile.TarFile,
    entries: dict[str, Entry],
    *,
    source_revision: str,
    signer_version: str,
) -> bytes:
    packages: dict[tuple[str, str, str], dict[str, object]] = {}
    status = _metadata_payload(archive, entries, "var/lib/dpkg/status")
    if status:
        for paragraph in status.decode("utf-8", "strict").split("\n\n"):
            fields: dict[str, str] = {}
            for line in paragraph.splitlines():
                if ": " in line and not line.startswith((" ", "\t")):
                    key, value = line.split(": ", 1)
                    fields[key] = value
            name = fields.get("Package", "")
            version = fields.get("Version", "")
            if name and version:
                packages[("deb", name, version)] = _spdx_package("deb", name, version)
    for path in sorted(entries):
        if not path.endswith(".dist-info/METADATA"):
            continue
        payload = _metadata_payload(archive, entries, path)
        if payload is None:
            continue
        message = BytesParser().parsebytes(payload)
        name = message.get("Name", "")
        version = message.get("Version", "")
        if name and version:
            packages[("python", name, version)] = _spdx_package("python", name, version)
    document = {
        "SPDXID": "SPDXRef-DOCUMENT",
        "creationInfo": {
            "created": "1970-01-01T00:00:00Z",
            "creators": ["Tool: runtime-images/scripts/signer_bundle.py"],
        },
        "dataLicense": "CC0-1.0",
        "documentNamespace": (
            "https://gitea.misaka.ai/inator3000/runtime-images/"
            f"signer-bundle/{signer_version}"
        ),
        "name": f"inator-signer-bundle-{signer_version}",
        "packages": [packages[key] for key in sorted(packages)],
        "spdxVersion": "SPDX-2.3",
    }
    return canonical_json(document)


def _spdx_package(kind: str, name: str, version: str) -> dict[str, object]:
    identifier = hashlib.sha256(f"{kind}\0{name}\0{version}".encode()).hexdigest()[:24]
    return {
        "SPDXID": f"SPDXRef-Package-{identifier}",
        "downloadLocation": "NOASSERTION",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceLocator": (
                    f"pkg:deb/debian/{name}@{version}"
                    if kind == "deb"
                    else f"pkg:pypi/{name.lower().replace('_', '-')}@{version}"
                ),
                "referenceType": "purl",
            }
        ],
        "filesAnalyzed": False,
        "name": name,
        "supplier": "NOASSERTION",
        "versionInfo": version,
    }


def build(
    *,
    source: Path,
    artifact: Path,
    sbom: Path,
    source_revision: str,
    signer_version: str,
    agent_kit_revision: str,
) -> dict[str, object]:
    for output in (artifact, sbom):
        if output.exists():
            raise BundleError(f"refusing to overwrite output: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(source, "r:") as archive:
        entries, _ = _collect(archive)
        identity = _identity(
            source_revision=source_revision,
            signer_version=signer_version,
            agent_kit_revision=agent_kit_revision,
        )
        entries[IDENTITY_PATH] = _virtual_file(IDENTITY_PATH, identity)
        _complete_directories(entries)
        _validate_tree(entries)
        manifest = canonical_json(
            {
                "entries": [entries[path].manifest() for path in sorted(entries)],
                "schema": 1,
            }
        )
        entries[MANIFEST_PATH] = _virtual_file(MANIFEST_PATH, manifest)
        sbom_payload = _spdx(
            archive,
            entries,
            source_revision=source_revision,
            signer_version=signer_version,
        )
        with (
            artifact.open("xb") as destination,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=destination, mtime=0, compresslevel=9
            ) as compressed,
            tarfile.open(
                fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT
            ) as output,
        ):
            for path in sorted(entries):
                entry = entries[path]
                output.addfile(
                    _tar_info(entry),
                    _payload(archive, entry) if entry.kind == "file" else None,
                )
        sbom.write_bytes(sbom_payload)
    if artifact.stat().st_size > MAX_ARTIFACT_BYTES:
        artifact.unlink(missing_ok=True)
        sbom.unlink(missing_ok=True)
        raise BundleError("standalone signer rootfs exceeds 256 MiB")
    artifact.chmod(0o444)
    sbom.chmod(0o444)
    result = verify(artifact)
    result["sbom_sha256"] = sha256_file(sbom)
    return result


def _entry_documents(source: Path) -> dict[str, dict[str, object]]:
    if source.is_symlink() or not source.is_file():
        raise BundleError("rootfs source is not a regular file")
    with tarfile.open(source, "r:") as archive:
        entries, _ = _collect(archive, include_nonsemantic=True)
    return {path: entry.manifest() for path, entry in entries.items()}


def _diagnose_entry_differences(
    left: dict[str, dict[str, object]],
    right: dict[str, dict[str, object]],
) -> tuple[int, int]:
    differences = [
        path for path in sorted(set(left) | set(right)) if left.get(path) != right.get(path)
    ]
    for path in differences[:64]:
        excluded = _has_prefix(path, NONSEMANTIC_PREFIXES)
        print(
            "signer-rootfs-difference="
            + canonical_json(
                {
                    "classification": (
                        "excluded-nonsemantic" if excluded else "semantic"
                    ),
                    "left": left.get(path),
                    "path": path,
                    "right": right.get(path),
                }
            )
            .decode("utf-8")
            .rstrip("\n")
        )
    if len(differences) > 64:
        print(f"signer-rootfs-differences-omitted={len(differences) - 64}")
    # Count semantic differences beyond the bounded diagnostics too.
    semantic = sum(
        not _has_prefix(path, NONSEMANTIC_PREFIXES) for path in differences
    )
    return len(differences), semantic


def compare_sources(left: Path, right: Path) -> dict[str, int]:
    """Prove two image exports differ only in explicitly disposable state.

    Diagnostics contain paths, normalized modes, sizes and digests, never file
    payloads. The comparison therefore identifies runner nondeterminism without
    copying log contents or other source bytes into Actions output.
    """

    left_entries = _entry_documents(left)
    right_entries = _entry_documents(right)
    differences, semantic = _diagnose_entry_differences(left_entries, right_entries)
    if semantic:
        raise BundleError(
            f"rootfs exports contain {semantic} semantic file-tree differences"
        )
    return {"excluded_differences": differences, "semantic_differences": semantic}


def _artifact_entry_documents(artifact: Path) -> dict[str, dict[str, object]]:
    verify(artifact)
    with tarfile.open(artifact, "r:gz") as archive:
        try:
            manifest = archive.getmember(MANIFEST_PATH)
        except KeyError as exc:
            raise BundleError("bundle rootfs manifest is missing") from exc
        payload = _read_member(archive, manifest)
    document = _strict_json(payload, name="rootfs manifest")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise BundleError("rootfs manifest entries are invalid")
    result: dict[str, dict[str, object]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise BundleError("rootfs manifest entry is invalid")
        path = str(entry["path"])
        if path in result:
            raise BundleError("rootfs manifest path is duplicated")
        result[path] = entry
    return result


def compare_artifacts(left: Path, right: Path) -> dict[str, object]:
    verify(left)
    verify(right)
    left_digest = sha256_file(left)
    right_digest = sha256_file(right)
    if left_digest == right_digest:
        return {"equal": True, "sha256": left_digest}
    print(f"signer-bundle-left-sha256={left_digest}")
    print(f"signer-bundle-right-sha256={right_digest}")
    left_entries = _artifact_entry_documents(left)
    right_entries = _artifact_entry_documents(right)
    differences, _ = _diagnose_entry_differences(left_entries, right_entries)
    raise BundleError(
        f"normalized signer bundles differ at {differences} manifest paths"
    )


def _json_document(
    payload: bytes, *, name: str, canonical: bool = False
) -> dict[str, object]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate field: {key}")
            result[key] = value
        return result

    try:
        document = json.loads(
            payload,
            object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite number: {value}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise BundleError(f"{name} is not strict JSON") from exc
    if not isinstance(document, dict):
        raise BundleError(f"{name} must be a JSON object")
    if canonical and payload != canonical_json(document):
        raise BundleError(f"{name} is not canonical JSON plus newline")
    return document


def _strict_json(payload: bytes, *, name: str) -> dict[str, object]:
    return _json_document(payload, name=name, canonical=True)


def _validate_sbom(
    payload: bytes,
    *,
    signer_version: str,
    source_revision: str,
    syft_image: str,
    expected_versions: dict[str, str] | None = None,
) -> None:
    document = _strict_json(payload, name="signer bundle SPDX SBOM")
    packages = document.get("packages")
    creation = document.get("creationInfo")
    if (
        document.get("spdxVersion") != "SPDX-2.3"
        or document.get("name") != f"inator-signer-bundle-{signer_version}"
        or document.get("documentNamespace")
        != (
            "https://gitea.misaka.ai/inator3000/runtime-images/"
            f"signer-bundle/{signer_version}"
        )
        or not isinstance(creation, dict)
        or creation.get("created") != "1970-01-01T00:00:00Z"
        or document.get("comment") != f"source revision {source_revision}; {syft_image}"
        or not isinstance(packages, list)
    ):
        raise BundleError("signer bundle SPDX SBOM contract is invalid")
    identifiers: set[str] = set()
    named_versions: dict[str, set[str]] = {}
    for package in packages:
        if not isinstance(package, dict):
            raise BundleError("signer bundle SPDX package is invalid")
        identifier = package.get("SPDXID")
        if not isinstance(identifier, str) or identifier in identifiers:
            raise BundleError("signer bundle SPDX package identity is invalid")
        identifiers.add(identifier)
        refs = package.get("externalRefs", [])
        if not isinstance(refs, list):
            raise BundleError("signer bundle SPDX external references are invalid")
        for reference in refs:
            if (
                isinstance(reference, dict)
                and reference.get("referenceType") == "purl"
                and isinstance(reference.get("referenceLocator"), str)
                and str(reference["referenceLocator"]).startswith("pkg:")
            ):
                name = str(package.get("name", "")).lower().replace("_", "-")
                version = package.get("versionInfo")
                if not name or not isinstance(version, str) or not version:
                    raise BundleError("signer bundle SPDX package version is invalid")
                named_versions.setdefault(name, set()).add(version)
    required = {"inator-agent-kit", "cryptography", "cffi", "pycparser"}
    if not required <= set(named_versions):
        raise BundleError("signer bundle SPDX lacks required package PURLs")
    if expected_versions is not None:
        for name, expected in expected_versions.items():
            if named_versions.get(name) != {expected}:
                raise BundleError(
                    f"signer bundle SPDX package version does not match manifest: {name}"
                )


def _sort_spdx_lists(document: dict[str, object]) -> None:
    for field in (
        "annotations",
        "documentDescribes",
        "files",
        "hasExtractedLicensingInfos",
        "packages",
        "relationships",
    ):
        values = document.get(field)
        if isinstance(values, list):
            values.sort(key=canonical_json)
    creation = document.get("creationInfo")
    if isinstance(creation, dict) and isinstance(creation.get("creators"), list):
        creation["creators"] = sorted(creation["creators"], key=str)
    packages = document.get("packages")
    if not isinstance(packages, list):
        return
    for package in packages:
        if not isinstance(package, dict):
            continue
        for field in ("checksums", "externalRefs", "licenseInfoFromFiles"):
            values = package.get(field)
            if isinstance(values, list):
                values.sort(
                    key=canonical_json if field != "licenseInfoFromFiles" else str
                )


def canonicalize_sbom(
    *,
    raw: Path,
    output: Path,
    source_revision: str,
    signer_version: str,
    syft_image: str,
) -> None:
    if output.exists():
        raise BundleError(f"refusing to overwrite output: {output}")
    if not COMMIT.fullmatch(source_revision) or not SAFE_VERSION.fullmatch(
        signer_version
    ):
        raise BundleError("signer SBOM release identity is invalid")
    if not SYFT_IMAGE.fullmatch(syft_image):
        raise BundleError("Syft image must be versioned and digest-pinned")
    document = _json_document(
        _read_bounded(raw, limit=MAX_JSON_BYTES, name="raw Syft SPDX SBOM"),
        name="raw Syft SPDX SBOM",
    )
    creation = document.get("creationInfo")
    if document.get("spdxVersion") != "SPDX-2.3" or not isinstance(creation, dict):
        raise BundleError("raw Syft SPDX contract is invalid")
    creators = creation.get("creators")
    if not isinstance(creators, list) or not any(
        isinstance(creator, str) and "syft" in creator.lower() for creator in creators
    ):
        raise BundleError("raw SPDX was not produced by Syft")
    creation["created"] = "1970-01-01T00:00:00Z"
    document["documentNamespace"] = (
        "https://gitea.misaka.ai/inator3000/runtime-images/"
        f"signer-bundle/{signer_version}"
    )
    document["name"] = f"inator-signer-bundle-{signer_version}"
    document["comment"] = f"source revision {source_revision}; {syft_image}"
    _sort_spdx_lists(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(canonical_json(document))
    output.chmod(0o444)
    _validate_sbom(
        output.read_bytes(),
        signer_version=signer_version,
        source_revision=source_revision,
        syft_image=syft_image,
    )


def _canonical_match(match: object) -> dict[str, object]:
    if not isinstance(match, dict):
        raise BundleError("signer bundle Grype match is invalid")
    vulnerability = match.get("vulnerability")
    artifact = match.get("artifact")
    if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
        raise BundleError(
            "signer bundle Grype match lacks an artifact or vulnerability"
        )
    fix = match.get("fix", vulnerability.get("fix"))
    if not isinstance(fix, dict):
        fix = {}
    versions = fix.get("versions", [])
    if not isinstance(versions, list) or any(
        not isinstance(version, str) or not version for version in versions
    ):
        raise BundleError("signer bundle Grype fix versions are invalid")
    result = {
        "artifact": {
            "name": str(artifact.get("name", "")),
            "purl": str(artifact.get("purl", "")),
            "type": str(artifact.get("type", "")),
            "version": str(artifact.get("version", "")),
        },
        "fix": {
            "state": str(fix.get("state", "")),
            "versions": sorted(set(versions)),
        },
        "vulnerability": {
            "id": str(vulnerability.get("id", "")),
            "namespace": str(vulnerability.get("namespace", "")),
            "severity": str(vulnerability.get("severity", "")),
        },
    }
    if not result["artifact"]["name"] or not result["vulnerability"]["id"]:
        raise BundleError("signer bundle Grype match identity is invalid")
    return result


def canonicalize_scan(
    *,
    raw: Path,
    output: Path,
    sbom: Path,
    scanner_image: str,
    database_url: str,
    database_sha256: str,
    database_built: str,
    database_schema: str,
) -> None:
    if output.exists():
        raise BundleError(f"refusing to overwrite output: {output}")
    if not GRYPE_IMAGE.fullmatch(scanner_image):
        raise BundleError("Grype scanner image must be digest-pinned")
    if not HTTPS_URL.fullmatch(database_url) or not SHA256.fullmatch(database_sha256):
        raise BundleError("Grype database URL or digest is invalid")
    if not re.fullmatch(r"v6\.[0-9]+\.[0-9]+", database_schema):
        raise BundleError("Grype database schema is invalid")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z", database_built):
        raise BundleError("Grype database build time is invalid")
    document = _json_document(
        _read_bounded(raw, limit=MAX_JSON_BYTES, name="raw Grype scan"),
        name="raw Grype scan",
    )
    matches = document.get("matches")
    if not isinstance(matches, list):
        raise BundleError("raw Grype scan lacks a matches list")
    normalized = [_canonical_match(match) for match in matches]
    normalized.sort(key=canonical_json)
    if any(left == right for left, right in pairwise(normalized)):
        raise BundleError("raw Grype scan contains a duplicate normalized match")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(
        canonical_json(
            {
                "database": {
                    "built": database_built,
                    "schema_version": database_schema,
                    "sha256": database_sha256,
                    "url": database_url,
                },
                "matches": normalized,
                "policy": "block-fixable-high-critical",
                "sbom_sha256": sha256_file(sbom),
                "scanner": {"image": scanner_image},
                "schema": 1,
            }
        )
    )
    output.chmod(0o444)
    _validate_scan(output.read_bytes())


def validate_fixable_fixture(raw: Path) -> None:
    document = _json_document(
        _read_bounded(raw, limit=MAX_JSON_BYTES, name="fixture Grype scan"),
        name="fixture Grype scan",
    )
    matches = document.get("matches")
    if not isinstance(matches, list):
        raise BundleError("fixture Grype scan lacks matches")
    for raw_match in matches:
        match = _canonical_match(raw_match)
        vulnerability = match["vulnerability"]
        fix = match["fix"]
        assert isinstance(vulnerability, dict)
        assert isinstance(fix, dict)
        if (
            str(vulnerability.get("severity", "")).lower() in {"high", "critical"}
            and isinstance(fix.get("versions"), list)
            and bool(fix["versions"])
        ):
            return
    raise BundleError("pinned Grype DB missed the fixable High/Critical fixture")


def _validate_scan(payload: bytes) -> dict[str, object]:
    document = _strict_json(payload, name="signer bundle Grype scan")
    matches = document.get("matches")
    database = document.get("database")
    scanner = document.get("scanner")
    if (
        set(document)
        != {"database", "matches", "policy", "sbom_sha256", "scanner", "schema"}
        or document.get("schema") != 1
        or document.get("policy") != "block-fixable-high-critical"
        or not SHA256.fullmatch(str(document.get("sbom_sha256", "")))
        or not isinstance(matches, list)
        or not isinstance(database, dict)
        or set(database) != {"built", "schema_version", "sha256", "url"}
        or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z",
            str(database.get("built", "")),
        )
        or not re.fullmatch(
            r"v6\.[0-9]+\.[0-9]+", str(database.get("schema_version", ""))
        )
        or not SHA256.fullmatch(str(database.get("sha256", "")))
        or not HTTPS_URL.fullmatch(str(database.get("url", "")))
        or not isinstance(scanner, dict)
        or set(scanner) != {"image"}
        or not GRYPE_IMAGE.fullmatch(str(scanner.get("image", "")))
    ):
        raise BundleError("signer bundle Grype scan contract is invalid")
    if matches != sorted(matches, key=canonical_json):
        raise BundleError("signer bundle Grype matches are not sorted")
    if any(left == right for left, right in pairwise(matches)):
        raise BundleError("signer bundle Grype matches are duplicated")
    for match in matches:
        if match != _canonical_match(match):
            raise BundleError("signer bundle Grype match is not canonical")
        assert isinstance(match, dict)
        vulnerability = match["vulnerability"]
        fix = match["fix"]
        assert isinstance(vulnerability, dict)
        assert isinstance(fix, dict)
        severity = str(vulnerability.get("severity", "")).lower()
        versions = fix.get("versions")
        if severity in {"high", "critical"} and isinstance(versions, list) and versions:
            raise BundleError(
                "signer bundle scan contains a fixable High/Critical vulnerability"
            )
    return document


def verify(artifact: Path) -> dict[str, object]:
    if artifact.is_symlink() or not artifact.is_file():
        raise BundleError("standalone signer rootfs is not a regular file")
    if artifact.stat().st_size < 1 or artifact.stat().st_size > MAX_ARTIFACT_BYTES:
        raise BundleError("standalone signer rootfs exceeds 256 MiB")
    seen: dict[str, tarfile.TarInfo] = {}
    payloads: dict[str, bytes] = {}
    previous = ""
    total = 0
    with tarfile.open(artifact, "r:gz") as archive:
        for member in archive:
            if len(seen) >= MAX_ENTRIES:
                raise BundleError("bundle has too many entries")
            path = _safe_path(member.name.rstrip("/"))
            if path in seen or (previous and path <= previous):
                raise BundleError("bundle paths are duplicated or not strictly sorted")
            previous = path
            if member.uid != 0 or member.gid != 0 or member.mtime != 0:
                raise BundleError(f"bundle metadata is not normalized: {path}")
            if member.isdir():
                if member.mode != 0o555:
                    raise BundleError(f"bundle directory mode is unsafe: {path}")
            elif member.isfile():
                if member.mode not in {0o444, 0o555}:
                    raise BundleError(f"bundle file mode is unsafe: {path}")
                payload = _read_member(archive, member)
                total += len(payload)
                if total > MAX_TOTAL_BYTES:
                    raise BundleError("bundle exceeds total size limit")
                payloads[path] = payload
            elif member.issym():
                _safe_symlink(path, member.linkname)
            else:
                raise BundleError(f"bundle contains unsupported node: {path}")
            seen[path] = member
    _validate_tree(
        {
            path: Entry(
                path=path,
                kind=(
                    "directory"
                    if member.isdir()
                    else "symlink"
                    if member.issym()
                    else "file"
                ),
                mode=member.mode,
            )
            for path, member in seen.items()
        }
    )
    manifest_payload = payloads.get(MANIFEST_PATH)
    identity_payload = payloads.get(IDENTITY_PATH)
    if manifest_payload is None or identity_payload is None:
        raise BundleError("bundle identity or rootfs manifest is missing")
    if len(manifest_payload) > MAX_MANIFEST_BYTES:
        raise BundleError("rootfs manifest exceeds its size limit")
    if len(identity_payload) > MAX_IDENTITY_BYTES:
        raise BundleError("bundle identity exceeds its size limit")
    manifest = _strict_json(manifest_payload, name="rootfs manifest")
    identity = _strict_json(identity_payload, name="bundle identity")
    listed = manifest.get("entries")
    if manifest.get("schema") != 1 or not isinstance(listed, list):
        raise BundleError("rootfs manifest schema is invalid")
    expected: dict[str, dict[str, object]] = {}
    for item in listed:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise BundleError("rootfs manifest entry is invalid")
        path = str(item["path"])
        kind = item.get("type")
        expected_fields = {"mode", "path", "type"}
        if kind == "file":
            expected_fields |= {"sha256", "size"}
        elif kind == "symlink":
            expected_fields.add("target")
        elif kind != "directory":
            raise BundleError("rootfs manifest entry type is invalid")
        if set(item) != expected_fields:
            raise BundleError("rootfs manifest entry fields are invalid")
        if path in expected or path == MANIFEST_PATH:
            raise BundleError("rootfs manifest path is duplicated or reserved")
        expected[path] = item
    if set(seen) != set(expected) | {MANIFEST_PATH}:
        raise BundleError("rootfs manifest does not cover the exact bundle tree")
    for path, item in expected.items():
        member = seen[path]
        kind = item.get("type")
        mode = item.get("mode")
        if mode != f"{member.mode:04o}":
            raise BundleError(f"rootfs manifest mode mismatch: {path}")
        if member.isdir() and kind != "directory":
            raise BundleError(f"rootfs manifest type mismatch: {path}")
        if member.issym() and (
            kind != "symlink" or item.get("target") != member.linkname
        ):
            raise BundleError(f"rootfs manifest symlink mismatch: {path}")
        if member.isfile() and (
            kind != "file"
            or item.get("size") != len(payloads[path])
            or item.get("sha256") != hashlib.sha256(payloads[path]).hexdigest()
        ):
            raise BundleError(f"rootfs manifest file mismatch: {path}")
    if set(identity) != {
        "agent_kit_revision",
        "runtime_id",
        "schema",
        "signer_version",
        "source_revision",
    }:
        raise BundleError("bundle runtime identity fields are invalid")
    if (
        identity.get("schema") != 1
        or identity.get("runtime_id") != "inator-standalone-signer-v1"
        or not COMMIT.fullmatch(str(identity.get("source_revision", "")))
        or not COMMIT.fullmatch(str(identity.get("agent_kit_revision", "")))
        or not SAFE_VERSION.fullmatch(str(identity.get("signer_version", "")))
    ):
        raise BundleError("bundle runtime identity is invalid")
    return {
        "artifact_sha256": sha256_file(artifact),
        "artifact_size": artifact.stat().st_size,
        "identity": identity,
        "rootfs_manifest_sha256": hashlib.sha256(manifest_payload).hexdigest(),
    }


def attest(
    *,
    artifact: Path,
    sbom: Path,
    scan: Path,
    metadata: Path,
    provenance: Path,
    checksums: Path,
    versions: Path,
) -> None:
    for output in (metadata, provenance, checksums):
        if output.exists():
            raise BundleError(f"refusing to overwrite output: {output}")
    verified = verify(artifact)
    identity = verified["identity"]
    assert isinstance(identity, dict)
    manifest = _json_document(
        _read_bounded(versions, limit=MAX_JSON_BYTES, name="versions manifest"),
        name="versions manifest",
    )
    sbom_payload = _read_bounded(
        sbom, limit=MAX_JSON_BYTES, name="signer bundle SPDX SBOM"
    )
    scan_payload = _read_bounded(
        scan, limit=MAX_JSON_BYTES, name="signer bundle Grype scan"
    )
    syft = manifest.get("syft")
    signer = manifest.get("signer")
    openssl = manifest.get("openssl")
    if not isinstance(syft, dict) or not SYFT_IMAGE.fullmatch(
        str(syft.get("image", ""))
    ):
        raise BundleError("versions manifest lacks the exact Syft image")
    if not isinstance(signer, dict) or not isinstance(openssl, dict):
        raise BundleError("versions manifest lacks signer/OpenSSL package versions")
    expected_versions: dict[str, str] = {}
    for manifest_name, package_name in (
        ("agentKit", "inator-agent-kit"),
        ("cryptography", "cryptography"),
        ("cffi", "cffi"),
        ("pycparser", "pycparser"),
    ):
        package = signer.get(manifest_name)
        if not isinstance(package, dict) or not isinstance(package.get("version"), str):
            raise BundleError(f"versions manifest signer.{manifest_name} is invalid")
        expected_versions[package_name] = str(package["version"])
    openssl_version = openssl.get("debianVersion")
    if not isinstance(openssl_version, str) or not openssl_version:
        raise BundleError("versions manifest Python OpenSSL version is invalid")
    expected_versions.update(
        {
            "libssl3t64": openssl_version,
            "openssl": openssl_version,
            "openssl-provider-legacy": openssl_version,
        }
    )
    _validate_sbom(
        sbom_payload,
        signer_version=str(identity["signer_version"]),
        source_revision=str(identity["source_revision"]),
        syft_image=str(syft["image"]),
        expected_versions=expected_versions,
    )
    scan_document = _validate_scan(scan_payload)
    grype = manifest.get("grype")
    if not isinstance(grype, dict) or not isinstance(grype.get("database"), dict):
        raise BundleError("versions manifest lacks Grype database materials")
    expected_scan = {
        "database": {
            "built": grype["database"].get("built"),
            "schema_version": grype["database"].get("schemaVersion"),
            "sha256": grype["database"].get("sha256"),
            "url": grype["database"].get("url"),
        },
        "scanner": {"image": grype.get("image")},
        "sbom_sha256": hashlib.sha256(sbom_payload).hexdigest(),
    }
    for key, expected in expected_scan.items():
        if scan_document.get(key) != expected:
            raise BundleError(f"signer bundle scan {key} does not match versions.json")
    artifact_digest = str(verified["artifact_sha256"])
    sbom_digest = hashlib.sha256(sbom_payload).hexdigest()
    scan_digest = hashlib.sha256(scan_payload).hexdigest()
    provenance_document = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://misaka.ai/inator/signer-rootfs-bundle/v1",
                "externalParameters": {
                    "signer_version": identity["signer_version"],
                },
                "internalParameters": {},
                "resolvedDependencies": [
                    *_materials(manifest, versions),
                ],
            },
            "runDetails": {
                "builder": {
                    "id": "https://gitea.misaka.ai/inator3000/runtime-images/.gitea/workflows/signer-release.yml"
                },
                "byproducts": [
                    {"name": sbom.name, "sha256": sbom_digest},
                    {"name": scan.name, "sha256": scan_digest},
                ],
                "metadata": {"invocationId": identity["source_revision"]},
            },
        },
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"digest": {"sha256": artifact_digest}, "name": artifact.name}],
    }
    provenance_payload = canonical_json(provenance_document)
    provenance.write_bytes(provenance_payload)
    metadata_document = {
        "agent_kit_revision": identity["agent_kit_revision"],
        "artifact": artifact.name,
        "artifact_sha256": artifact_digest,
        "artifact_size": verified["artifact_size"],
        "provenance": provenance.name,
        "provenance_sha256": hashlib.sha256(provenance_payload).hexdigest(),
        "rootfs_manifest_sha256": verified["rootfs_manifest_sha256"],
        "runtime_id": identity["runtime_id"],
        "sbom": sbom.name,
        "sbom_sha256": sbom_digest,
        "scan": scan.name,
        "scan_sha256": scan_digest,
        "schema": 1,
        "signer_version": identity["signer_version"],
        "source_revision": identity["source_revision"],
    }
    metadata_payload = canonical_json(metadata_document)
    metadata.write_bytes(metadata_payload)
    files = (artifact, sbom, scan, provenance, metadata)
    checksums.write_text(
        "".join(f"{sha256_file(path)}  {path.name}\n" for path in sorted(files)),
        encoding="ascii",
    )
    for output in (metadata, provenance, checksums):
        output.chmod(0o444)


def _materials(manifest: dict[str, object], path: Path) -> list[dict[str, object]]:
    signer = manifest.get("signer")
    python = manifest.get("python")
    syft = manifest.get("syft")
    grype = manifest.get("grype")
    if (
        not isinstance(signer, dict)
        or not isinstance(python, dict)
        or not isinstance(syft, dict)
        or not isinstance(grype, dict)
    ):
        raise BundleError("versions manifest lacks signer/Python/Syft/Grype materials")
    materials = [
        {
            "digest": {"sha256": sha256_file(path)},
            "uri": "git+https://gitea.misaka.ai/inator3000/runtime-images#versions.json",
        },
        {
            "digest": _image_digest(str(python.get("image", ""))),
            "uri": f"docker://{python.get('image')}",
        },
        {
            "digest": _image_digest(str(syft.get("image", ""))),
            "uri": f"docker://{syft.get('image')}",
        },
        {
            "digest": _image_digest(str(grype.get("image", ""))),
            "uri": f"docker://{grype.get('image')}",
        },
    ]
    database = grype.get("database")
    if (
        not isinstance(database, dict)
        or not SHA256.fullmatch(str(database.get("sha256", "")))
        or not HTTPS_URL.fullmatch(str(database.get("url", "")))
    ):
        raise BundleError("versions manifest Grype database is invalid")
    materials.append(
        {
            "digest": {"sha256": database["sha256"]},
            "uri": database["url"],
        }
    )
    for name in ("agentKit", "cryptography", "cffi", "pycparser"):
        package = signer.get(name)
        if not isinstance(package, dict) or not SHA256.fullmatch(
            str(package.get("sha256", ""))
        ):
            raise BundleError(f"versions manifest signer.{name} is invalid")
        uri = package.get("artifact")
        if not isinstance(uri, str) or not uri.startswith("https://"):
            raise BundleError(f"versions manifest signer.{name} artifact is invalid")
        materials.append(
            {
                "digest": {"sha256": package["sha256"]},
                "uri": uri,
            }
        )
    return materials


def _image_digest(image: str) -> dict[str, str]:
    marker = "@sha256:"
    if marker not in image or not SHA256.fullmatch(image.rsplit(marker, 1)[1]):
        raise BundleError("versions manifest image is not digest-pinned")
    return {"sha256": image.rsplit(marker, 1)[1]}


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build")
    build_parser.add_argument("--source", type=Path, required=True)
    build_parser.add_argument("--artifact", type=Path, required=True)
    build_parser.add_argument("--sbom", type=Path, required=True)
    build_parser.add_argument("--source-revision", required=True)
    build_parser.add_argument("--signer-version", required=True)
    build_parser.add_argument("--agent-kit-revision", required=True)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--artifact", type=Path, required=True)
    scan_parser = commands.add_parser("validate-scan")
    scan_parser.add_argument("--scan", type=Path, required=True)
    sbom_parser = commands.add_parser("canonicalize-sbom")
    sbom_parser.add_argument("--raw", type=Path, required=True)
    sbom_parser.add_argument("--output", type=Path, required=True)
    sbom_parser.add_argument("--source-revision", required=True)
    sbom_parser.add_argument("--signer-version", required=True)
    sbom_parser.add_argument("--syft-image", required=True)
    canonical_scan_parser = commands.add_parser("canonicalize-scan")
    canonical_scan_parser.add_argument("--raw", type=Path, required=True)
    canonical_scan_parser.add_argument("--output", type=Path, required=True)
    canonical_scan_parser.add_argument("--sbom", type=Path, required=True)
    canonical_scan_parser.add_argument("--scanner-image", required=True)
    canonical_scan_parser.add_argument("--database-url", required=True)
    canonical_scan_parser.add_argument("--database-sha256", required=True)
    canonical_scan_parser.add_argument("--database-built", required=True)
    canonical_scan_parser.add_argument("--database-schema", required=True)
    fixture_parser = commands.add_parser("validate-fixable-fixture")
    fixture_parser.add_argument("--raw", type=Path, required=True)
    compare_sources_parser = commands.add_parser("compare-sources")
    compare_sources_parser.add_argument("--left", type=Path, required=True)
    compare_sources_parser.add_argument("--right", type=Path, required=True)
    compare_artifacts_parser = commands.add_parser("compare-artifacts")
    compare_artifacts_parser.add_argument("--left", type=Path, required=True)
    compare_artifacts_parser.add_argument("--right", type=Path, required=True)
    attest_parser = commands.add_parser("attest")
    for name in (
        "artifact",
        "sbom",
        "scan",
        "metadata",
        "provenance",
        "checksums",
        "versions",
    ):
        attest_parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "build":
            result = build(
                source=args.source,
                artifact=args.artifact,
                sbom=args.sbom,
                source_revision=args.source_revision,
                signer_version=args.signer_version,
                agent_kit_revision=args.agent_kit_revision,
            )
            print(canonical_json(result).decode(), end="")
        elif args.command == "verify":
            print(canonical_json(verify(args.artifact)).decode(), end="")
        elif args.command == "validate-scan":
            _validate_scan(
                _read_bounded(
                    args.scan, limit=MAX_JSON_BYTES, name="signer bundle Grype scan"
                )
            )
        elif args.command == "canonicalize-sbom":
            canonicalize_sbom(
                raw=args.raw,
                output=args.output,
                source_revision=args.source_revision,
                signer_version=args.signer_version,
                syft_image=args.syft_image,
            )
        elif args.command == "canonicalize-scan":
            canonicalize_scan(
                raw=args.raw,
                output=args.output,
                sbom=args.sbom,
                scanner_image=args.scanner_image,
                database_url=args.database_url,
                database_sha256=args.database_sha256,
                database_built=args.database_built,
                database_schema=args.database_schema,
            )
        elif args.command == "validate-fixable-fixture":
            validate_fixable_fixture(args.raw)
        elif args.command == "compare-sources":
            print(canonical_json(compare_sources(args.left, args.right)).decode(), end="")
        elif args.command == "compare-artifacts":
            print(
                canonical_json(compare_artifacts(args.left, args.right)).decode(),
                end="",
            )
        else:
            attest(
                artifact=args.artifact,
                sbom=args.sbom,
                scan=args.scan,
                metadata=args.metadata,
                provenance=args.provenance,
                checksums=args.checksums,
                versions=args.versions,
            )
    except (BundleError, OSError, tarfile.TarError) as exc:
        raise SystemExit(f"signer-bundle: {exc}") from exc


if __name__ == "__main__":
    main()
