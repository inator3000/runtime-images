#!/usr/bin/env python3

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.parser import BytesParser
from itertools import pairwise
from pathlib import Path, PurePosixPath
from typing import BinaryIO

MAX_ENTRIES = 100_000
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_SECURITY_DOCUMENT_BYTES = 1024 * 1024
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
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
TRUSTED_VEX_ROOT = PurePosixPath("/usr/local")
OPENVEX_PATH = "usr/share/inator3000/security/openvex.json"
SECURITY_EVIDENCE_PATH = "usr/share/inator3000/security/evidence.json"
# A pinned Grype database only knows what was published before it was built. A
# release scanned with an older one is blind to every later advisory, so the
# manifest pin has to be refreshed before each signer release.
MAX_DATABASE_AGE = timedelta(days=7)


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
        path
        for path in sorted(set(left) | set(right))
        if left.get(path) != right.get(path)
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
    semantic = sum(not _has_prefix(path, NONSEMANTIC_PREFIXES) for path in differences)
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


def _exact_fields(
    value: dict[str, object],
    *,
    name: str,
    required: set[str],
    optional: set[str] | None = None,
) -> None:
    optional = optional or set()
    if missing := required - set(value):
        raise BundleError(f"{name} is missing fields: {', '.join(sorted(missing))}")
    if unknown := set(value) - required - optional:
        raise BundleError(
            f"{name} has unsupported fields: {', '.join(sorted(unknown))}"
        )


def _present_string(value: object, *, name: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise BundleError(f"{name} must be a non-empty normalized string")
    return value


def _timestamp(value: object, *, name: str) -> str:
    timestamp = _present_string(value, name=name)
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise BundleError(f"{name} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise BundleError(f"{name} must include a timezone")
    return timestamp


def require_fresh_database(built: str, *, now: datetime) -> None:
    built_at = datetime.fromisoformat(_timestamp(built, name="Grype database build time"))
    if built_at > now + timedelta(minutes=5):
        raise BundleError("Grype database build time is in the future")
    if now - built_at > MAX_DATABASE_AGE:
        raise BundleError(
            f"Grype database built {built} is older than "
            f"{MAX_DATABASE_AGE.days} days; pin a current database in versions.json"
        )


def _versioned_purl(value: object, *, name: str) -> str:
    purl = _present_string(value, name=name)
    if (
        not purl.startswith("pkg:")
        or any(character.isspace() for character in purl)
        or "*" in purl
    ):
        raise BundleError(f"{name} must be an exact package URL")
    coordinate = purl.split("?", 1)[0].split("#", 1)[0]
    if "/" not in coordinate or "@" not in coordinate.rsplit("/", 1)[-1]:
        raise BundleError(f"{name} must include an exact package version")
    if not coordinate.rsplit("@", 1)[1]:
        raise BundleError(f"{name} must include an exact package version")
    return purl


def _validate_openvex(payload: bytes) -> dict[str, object]:
    document = _json_document(payload, name="tracked OpenVEX document")
    _exact_fields(
        document,
        name="OpenVEX document",
        required={"@context", "@id", "author", "timestamp", "version", "statements"},
        optional={"role", "last_updated"},
    )
    if document.get("@context") != OPENVEX_CONTEXT:
        raise BundleError("OpenVEX context is invalid")
    document_id = _present_string(document.get("@id"), name="OpenVEX @id")
    if not document_id.startswith("https://"):
        raise BundleError("OpenVEX @id must be an HTTPS IRI")
    _present_string(document.get("author"), name="OpenVEX author")
    _timestamp(document.get("timestamp"), name="OpenVEX timestamp")
    if "last_updated" in document:
        _timestamp(document["last_updated"], name="OpenVEX last_updated")
    if "role" in document:
        _present_string(document["role"], name="OpenVEX role")
    if type(document.get("version")) is not int or int(document["version"]) < 1:
        raise BundleError("OpenVEX version must be a positive integer")
    statements = document.get("statements")
    if not isinstance(statements, list) or not 1 <= len(statements) <= 64:
        raise BundleError("OpenVEX must contain 1 to 64 statements")
    declarations: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, raw_statement in enumerate(statements):
        if not isinstance(raw_statement, dict):
            raise BundleError(f"OpenVEX statement {index} must be an object")
        _exact_fields(
            raw_statement,
            name=f"OpenVEX statement {index}",
            required={"vulnerability", "products", "status", "status_notes"},
            optional={"@id", "timestamp", "last_updated", "version"},
        )
        if raw_statement.get("status") != "fixed":
            raise BundleError(f"OpenVEX statement {index} status must be fixed")
        notes = _present_string(
            raw_statement.get("status_notes"),
            name=f"OpenVEX statement {index} status_notes",
        )
        if len(notes) < 20:
            raise BundleError("OpenVEX fixed status requires remediation evidence")
        if "@id" in raw_statement:
            _present_string(raw_statement["@id"], name=f"OpenVEX statement {index} @id")
        if "timestamp" in raw_statement:
            _timestamp(
                raw_statement["timestamp"],
                name=f"OpenVEX statement {index} timestamp",
            )
        if "last_updated" in raw_statement:
            _timestamp(
                raw_statement["last_updated"],
                name=f"OpenVEX statement {index} last_updated",
            )
        if "version" in raw_statement and (
            type(raw_statement["version"]) is not int
            or int(raw_statement["version"]) < 1
        ):
            raise BundleError(
                f"OpenVEX statement {index} version must be a positive integer"
            )
        vulnerability = raw_statement.get("vulnerability")
        products = raw_statement.get("products")
        if not isinstance(vulnerability, dict):
            raise BundleError(f"OpenVEX statement {index} vulnerability is invalid")
        _exact_fields(
            vulnerability,
            name=f"OpenVEX statement {index} vulnerability",
            required={"name"},
        )
        vulnerability_id = _present_string(
            vulnerability.get("name"),
            name=f"OpenVEX statement {index} vulnerability name",
        )
        if not CVE.fullmatch(vulnerability_id):
            raise BundleError("OpenVEX vulnerability must be an exact CVE identifier")
        if not isinstance(products, list) or len(products) != 1:
            raise BundleError("OpenVEX statement must name exactly one product")
        product = products[0]
        if not isinstance(product, dict):
            raise BundleError("OpenVEX product is invalid")
        _exact_fields(product, name="OpenVEX product", required={"@id"})
        purl = _versioned_purl(product.get("@id"), name="OpenVEX product")
        pair = (vulnerability_id, purl)
        if pair in seen:
            raise BundleError("OpenVEX declaration is duplicated")
        seen.add(pair)
        declarations.append({"product": purl, "vulnerability": vulnerability_id})
    declarations.sort(key=canonical_json)
    return {
        "declarations": declarations,
        "document_id": document_id,
        "document_sha256": hashlib.sha256(payload).hexdigest(),
    }


def _optional_openvex(vex: Path | None) -> dict[str, object]:
    """Validate the tracked OpenVEX, or describe its absence.

    A runtime that carries no backports has no OpenVEX document. Its scan then
    records no declaration and a null document identity, and the paired
    security evidence must list no backports.
    """
    if vex is None:
        return {"declarations": [], "document_id": None, "document_sha256": None}
    return _validate_openvex(
        _read_bounded(vex, limit=MAX_SECURITY_DOCUMENT_BYTES, name="tracked OpenVEX")
    )


def _validate_security_evidence(
    payload: bytes, *, declarations: list[dict[str, str]]
) -> dict[str, object]:
    document = _json_document(payload, name="tracked security evidence")
    _exact_fields(
        document,
        name="security evidence",
        required={"schemaVersion", "python", "uv", "backports"},
    )
    python = document.get("python")
    uv = document.get("uv")
    backports = document.get("backports")
    if (
        type(document.get("schemaVersion")) is not int
        or document.get("schemaVersion") != 1
        or not isinstance(python, dict)
        or not isinstance(uv, dict)
    ):
        raise BundleError("security evidence schema is invalid")
    _exact_fields(
        python,
        name="security evidence Python",
        required={"version", "upstreamImage"},
    )
    python_version = _present_string(
        python.get("version"), name="security evidence Python version"
    )
    _present_string(python.get("upstreamImage"), name="security evidence Python image")
    _exact_fields(
        uv,
        name="security evidence uv",
        required={"version", "artifactSha256", "artifact"},
    )
    _present_string(uv.get("version"), name="security evidence uv version")
    _present_string(uv.get("artifact"), name="security evidence uv artifact")
    if not SHA256.fullmatch(str(uv.get("artifactSha256", ""))):
        raise BundleError("security evidence uv digest is invalid")
    # Backports and OpenVEX declarations pair one-to-one (checked below), so a
    # runtime without OpenVEX must list no backports and one with it cannot be empty.
    if not isinstance(backports, list):
        raise BundleError("security evidence backports are invalid")
    declared = {
        (str(item["vulnerability"]), str(item["product"])) for item in declarations
    }
    expected_product = f"pkg:generic/python@{python_version}"
    if any(product != expected_product for _, product in declared):
        raise BundleError("OpenVEX product does not match security evidence Python")
    patches: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, raw_backport in enumerate(backports):
        if not isinstance(raw_backport, dict):
            raise BundleError(f"security backport {index} is invalid")
        _exact_fields(
            raw_backport,
            name=f"security backport {index}",
            required={
                "vulnerability",
                "upstreamCommit",
                "path",
                "originalSha256",
                "patchedSha256",
            },
        )
        vulnerability = _present_string(
            raw_backport.get("vulnerability"),
            name=f"security backport {index} vulnerability",
        )
        path = _present_string(
            raw_backport.get("path"), name=f"security backport {index} path"
        )
        if (
            vulnerability in seen
            or not CVE.fullmatch(vulnerability)
            or not COMMIT.fullmatch(str(raw_backport.get("upstreamCommit", "")))
            or not SHA256.fullmatch(str(raw_backport.get("originalSha256", "")))
            or not SHA256.fullmatch(str(raw_backport.get("patchedSha256", "")))
            or raw_backport.get("originalSha256") == raw_backport.get("patchedSha256")
            or not path.startswith("/usr/local/")
            or PurePosixPath(path).as_posix() != path
            or ".." in PurePosixPath(path).parts
            or any(character in path for character in ("\0", "\n", "\r", "\\"))
        ):
            raise BundleError(f"security backport {index} is unsafe")
        seen.add(vulnerability)
        patches.append(
            {
                "path": path,
                "patched_sha256": str(raw_backport["patchedSha256"]),
                "vulnerability": vulnerability,
            }
        )
    if {(item["vulnerability"], expected_product) for item in patches} != declared:
        raise BundleError("OpenVEX declarations and security backports differ")
    patches.sort(key=canonical_json)
    return {
        "document_sha256": hashlib.sha256(payload).hexdigest(),
        "patches": patches,
        "python_image": str(python["upstreamImage"]),
        "python_version": python_version,
        "uv_sha256": str(uv["artifactSha256"]),
        "uv_version": str(uv["version"]),
    }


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


def _is_exact_generic_python_artifact(
    artifact: dict[str, object], *, product: str
) -> bool:
    prefix = "pkg:generic/python@"
    version = product.removeprefix(prefix)
    return (
        product.startswith(prefix)
        and bool(re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", version))
        and artifact.get("name") == "python"
        and artifact.get("version") == version
        and artifact.get("purl") == product
    )


def _trusted_locations(
    artifact: dict[str, object], *, index: int, allow_missing: bool
) -> list[str]:
    raw_locations = artifact.get("locations")
    if raw_locations is None:
        if allow_missing:
            return []
        raise BundleError(
            f"ignored Grype match {index} has no trusted artifact location"
        )
    if not isinstance(raw_locations, list):
        raise BundleError(f"ignored Grype match {index} locations are invalid")
    if not raw_locations:
        if allow_missing:
            return []
        raise BundleError(
            f"ignored Grype match {index} has no trusted artifact location"
        )
    locations: set[str] = set()
    for raw_location in raw_locations:
        if not isinstance(raw_location, dict):
            raise BundleError(f"ignored Grype match {index} location is invalid")
        observed = False
        for field in ("path", "accessPath"):
            if field not in raw_location:
                continue
            value = _present_string(
                raw_location.get(field),
                name=f"ignored Grype match {index} {field}",
            )
            if (
                not value.startswith("/")
                or PurePosixPath(value).as_posix() != value
                or ".." in PurePosixPath(value).parts
                or any(character in value for character in ("\0", "\n", "\r"))
            ):
                raise BundleError(
                    f"ignored Grype match {index} location is not normalized"
                )
            try:
                relative = PurePosixPath(value).relative_to(TRUSTED_VEX_ROOT)
            except ValueError as exc:
                raise BundleError(
                    f"ignored Grype match {index} is outside /usr/local"
                ) from exc
            if not relative.parts:
                raise BundleError(
                    f"ignored Grype match {index} does not identify a runtime entry"
                )
            locations.add(value)
            observed = True
        if not observed:
            raise BundleError(f"ignored Grype match {index} location has no path")
    return sorted(locations)


def _canonical_suppression(
    raw_match: object,
    *,
    index: int,
    declarations: set[tuple[str, str]],
) -> tuple[tuple[str, str], dict[str, object]]:
    if not isinstance(raw_match, dict):
        raise BundleError(f"ignored Grype match {index} is invalid")
    vulnerability = raw_match.get("vulnerability")
    artifact = raw_match.get("artifact")
    if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
        raise BundleError(f"ignored Grype match {index} lacks identity")
    match = _canonical_match(raw_match)
    canonical_vulnerability = match["vulnerability"]
    canonical_fix = match["fix"]
    assert isinstance(canonical_vulnerability, dict)
    assert isinstance(canonical_fix, dict)
    vulnerability_id = str(canonical_vulnerability["id"])
    severity = str(canonical_vulnerability["severity"]).lower()
    versions = canonical_fix["versions"]
    if severity not in {"high", "critical"}:
        raise BundleError(f"ignored Grype match {index} is not High/Critical")
    if (
        canonical_fix["state"] != "fixed"
        or not isinstance(versions, list)
        or not versions
    ):
        raise BundleError(f"ignored Grype match {index} is not fixable")
    purl = _versioned_purl(
        artifact.get("purl"), name=f"ignored Grype match {index} product"
    )
    pair = (vulnerability_id, purl)
    if pair not in declarations:
        raise BundleError("OpenVEX suppressed an undeclared vulnerability/product pair")
    rules = raw_match.get("appliedIgnoreRules")
    if not isinstance(rules, list) or not rules:
        raise BundleError(f"ignored Grype match {index} lacks applied OpenVEX rules")
    for raw_rule in rules:
        if not isinstance(raw_rule, dict):
            raise BundleError(f"ignored Grype match {index} rule is invalid")
        if raw_rule.get("namespace") != "vex" or raw_rule.get("vex-status") != "fixed":
            raise BundleError(f"ignored Grype match {index} was not fixed by OpenVEX")
        rule_vulnerability = raw_rule.get("vulnerability")
        if rule_vulnerability not in {None, "", vulnerability_id}:
            raise BundleError(
                f"ignored Grype match {index} vulnerability is mismatched"
            )
    canonical_artifact = match["artifact"]
    assert isinstance(canonical_artifact, dict)
    result = dict(match)
    result["locations"] = _trusted_locations(
        artifact,
        index=index,
        allow_missing=_is_exact_generic_python_artifact(
            canonical_artifact, product=purl
        ),
    )
    return pair, result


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
    vex: Path | None,
    security_evidence: Path,
    source_revision: str,
    now: datetime | None = None,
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
    require_fresh_database(database_built, now=now or datetime.now(UTC))
    if not COMMIT.fullmatch(source_revision):
        raise BundleError("signer scan source revision is invalid")
    vex_manifest = _optional_openvex(vex)
    declarations_list = vex_manifest["declarations"]
    assert isinstance(declarations_list, list)
    declarations = {
        (str(item["vulnerability"]), str(item["product"]))
        for item in declarations_list
        if isinstance(item, dict)
    }
    evidence_payload = _read_bounded(
        security_evidence,
        limit=MAX_SECURITY_DOCUMENT_BYTES,
        name="tracked security evidence",
    )
    evidence_manifest = _validate_security_evidence(
        evidence_payload, declarations=declarations_list
    )
    document = _json_document(
        _read_bounded(raw, limit=MAX_JSON_BYTES, name="raw Grype scan"),
        name="raw Grype scan",
    )
    matches = document.get("matches")
    # Grype omits an empty ignoredMatches. Without OpenVEX that is every scan;
    # with OpenVEX it means no statement applied, which the declaration
    # coverage check below reports as such.
    ignored_matches = document.get("ignoredMatches", [])
    if not isinstance(matches, list) or not isinstance(ignored_matches, list):
        raise BundleError("raw Grype scan lacks matches or ignoredMatches")
    normalized = [_canonical_match(match) for match in matches]
    normalized.sort(key=canonical_json)
    if any(left == right for left, right in pairwise(normalized)):
        raise BundleError("raw Grype scan contains a duplicate normalized match")
    suppressions: list[dict[str, object]] = []
    suppression_counts: Counter[tuple[str, str]] = Counter()
    for index, raw_match in enumerate(ignored_matches):
        pair, suppression = _canonical_suppression(
            raw_match, index=index, declarations=declarations
        )
        suppression_counts[pair] += 1
        suppressions.append(suppression)
    if set(suppression_counts) != declarations:
        raise BundleError("OpenVEX declaration did not match an ignored vulnerability")
    if any(count != 1 for count in suppression_counts.values()):
        raise BundleError(
            "OpenVEX declaration matched multiple ignored vulnerabilities"
        )
    suppressions.sort(key=canonical_json)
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
                "schema": 2,
                "vex": {
                    "declarations": declarations_list,
                    "document_id": vex_manifest["document_id"],
                    "document_sha256": vex_manifest["document_sha256"],
                    "security_evidence_sha256": evidence_manifest["document_sha256"],
                    "source_revision": source_revision,
                    "suppressions": suppressions,
                },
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
    vex = document.get("vex")
    if (
        set(document)
        != {"database", "matches", "policy", "sbom_sha256", "scanner", "schema", "vex"}
        or document.get("schema") != 2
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
        or not isinstance(vex, dict)
        or set(vex)
        != {
            "declarations",
            "document_id",
            "document_sha256",
            "security_evidence_sha256",
            "source_revision",
            "suppressions",
        }
        or not SHA256.fullmatch(str(vex.get("security_evidence_sha256", "")))
        or not COMMIT.fullmatch(str(vex.get("source_revision", "")))
    ):
        raise BundleError("signer bundle Grype scan contract is invalid")
    has_openvex = vex.get("document_id") is not None
    if has_openvex and (
        not str(vex.get("document_id", "")).startswith("https://")
        or not SHA256.fullmatch(str(vex.get("document_sha256", "")))
    ):
        raise BundleError("signer bundle Grype scan contract is invalid")
    if not has_openvex and (
        vex.get("document_sha256") is not None
        or vex.get("declarations") != []
        or vex.get("suppressions") != []
    ):
        raise BundleError("signer bundle scan without OpenVEX must declare nothing")
    if matches != sorted(matches, key=canonical_json):
        raise BundleError("signer bundle Grype matches are not sorted")
    if any(left == right for left, right in pairwise(matches)):
        raise BundleError("signer bundle Grype matches are duplicated")
    blocking: list[dict[str, object]] = []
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
            blocking.append(match)
    declarations_value = vex.get("declarations")
    suppressions_value = vex.get("suppressions")
    if not isinstance(declarations_value, list) or (
        has_openvex and not declarations_value
    ):
        raise BundleError("signer bundle OpenVEX declarations are invalid")
    if declarations_value != sorted(declarations_value, key=canonical_json):
        raise BundleError("signer bundle OpenVEX declarations are not sorted")
    declarations: set[tuple[str, str]] = set()
    for declaration in declarations_value:
        if not isinstance(declaration, dict) or set(declaration) != {
            "product",
            "vulnerability",
        }:
            raise BundleError("signer bundle OpenVEX declaration is invalid")
        vulnerability = str(declaration.get("vulnerability", ""))
        product = _versioned_purl(
            declaration.get("product"), name="signer bundle OpenVEX product"
        )
        pair = (vulnerability, product)
        if not CVE.fullmatch(vulnerability) or pair in declarations:
            raise BundleError("signer bundle OpenVEX declaration identity is invalid")
        declarations.add(pair)
    if not isinstance(suppressions_value, list) or suppressions_value != sorted(
        suppressions_value, key=canonical_json
    ):
        raise BundleError("signer bundle OpenVEX suppressions are invalid")
    suppression_counts: Counter[tuple[str, str]] = Counter()
    for suppression in suppressions_value:
        if not isinstance(suppression, dict) or set(suppression) != {
            "artifact",
            "fix",
            "locations",
            "vulnerability",
        }:
            raise BundleError("signer bundle OpenVEX suppression is invalid")
        if suppression != {
            **_canonical_match(suppression),
            "locations": suppression["locations"],
        }:
            raise BundleError("signer bundle OpenVEX suppression is not canonical")
        artifact = suppression["artifact"]
        vulnerability = suppression["vulnerability"]
        fix = suppression["fix"]
        locations = suppression["locations"]
        assert isinstance(artifact, dict)
        assert isinstance(vulnerability, dict)
        assert isinstance(fix, dict)
        pair = (str(vulnerability.get("id", "")), str(artifact.get("purl", "")))
        if (
            str(vulnerability.get("severity", "")).lower() not in {"high", "critical"}
            or fix.get("state") != "fixed"
            or not isinstance(fix.get("versions"), list)
            or not fix["versions"]
            or not isinstance(locations, list)
            or locations != sorted(set(locations))
            or (
                not locations
                and not _is_exact_generic_python_artifact(
                    artifact, product=str(artifact.get("purl", ""))
                )
            )
        ):
            raise BundleError("signer bundle OpenVEX suppression is not actionable")
        for location in locations:
            if not isinstance(location, str):
                raise BundleError("signer bundle OpenVEX location is invalid")
            try:
                relative = PurePosixPath(location).relative_to(TRUSTED_VEX_ROOT)
            except ValueError as exc:
                raise BundleError(
                    "signer bundle OpenVEX location is untrusted"
                ) from exc
            if not relative.parts or PurePosixPath(location).as_posix() != location:
                raise BundleError("signer bundle OpenVEX location is untrusted")
        if pair not in declarations:
            raise BundleError("signer bundle OpenVEX suppression is undeclared")
        suppression_counts[pair] += 1
        print(
            canonical_json(
                {
                    "classification": "vex-fixed",
                    "package": artifact.get("name"),
                    "product": artifact.get("purl"),
                    "vulnerability": vulnerability.get("id"),
                }
            ).decode(),
            end="",
        )
    if set(suppression_counts) != declarations or any(
        count != 1 for count in suppression_counts.values()
    ):
        raise BundleError("signer bundle OpenVEX coverage is not exact")
    if blocking:
        for match in blocking:
            artifact = match["artifact"]
            vulnerability = match["vulnerability"]
            fix = match["fix"]
            assert isinstance(artifact, dict)
            assert isinstance(vulnerability, dict)
            assert isinstance(fix, dict)
            print(
                canonical_json(
                    {
                        "classification": "blocked-fixable-high-critical",
                        "fixed_versions": fix.get("versions"),
                        "package": artifact.get("name"),
                        "product": artifact.get("purl"),
                        "severity": vulnerability.get("severity"),
                        "version": artifact.get("version"),
                        "vulnerability": vulnerability.get("id"),
                    }
                ).decode(),
                end="",
            )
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
    vex: Path | None,
    security_evidence: Path,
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
    vex_manifest = _optional_openvex(vex)
    declarations = vex_manifest["declarations"]
    assert isinstance(declarations, list)
    security_evidence_payload = _read_bounded(
        security_evidence,
        limit=MAX_SECURITY_DOCUMENT_BYTES,
        name="tracked security evidence",
    )
    security_manifest = _validate_security_evidence(
        security_evidence_payload, declarations=declarations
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
    scan_vex = scan_document.get("vex")
    if not isinstance(scan_vex, dict) or scan_vex != {
        "declarations": declarations,
        "document_id": vex_manifest["document_id"],
        "document_sha256": vex_manifest["document_sha256"],
        "security_evidence_sha256": security_manifest["document_sha256"],
        "source_revision": identity["source_revision"],
        "suppressions": scan_vex.get("suppressions")
        if isinstance(scan_vex, dict)
        else None,
    }:
        raise BundleError("signer bundle scan is not bound to tracked OpenVEX evidence")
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
    python = manifest.get("python")
    uv = manifest.get("uv")
    if (
        not isinstance(python, dict)
        or not isinstance(uv, dict)
        or security_manifest["python_image"] != python.get("image")
        or security_manifest["python_version"] != python.get("version")
        or security_manifest["uv_sha256"] != uv.get("sha256")
        or security_manifest["uv_version"] != uv.get("version")
    ):
        raise BundleError("security evidence does not match versions.json")
    artifact_entries = _artifact_entry_documents(artifact)
    if vex_manifest["document_sha256"] is None and OPENVEX_PATH in artifact_entries:
        raise BundleError(
            f"standalone signer rootfs carries {OPENVEX_PATH} the release does not declare"
        )
    for path, expected_digest in (
        (OPENVEX_PATH, vex_manifest["document_sha256"]),
        (SECURITY_EVIDENCE_PATH, security_manifest["document_sha256"]),
    ):
        if expected_digest is None:
            continue
        entry = artifact_entries.get(path)
        if (
            not isinstance(entry, dict)
            or entry.get("type") != "file"
            or entry.get("sha256") != expected_digest
        ):
            raise BundleError(f"standalone signer rootfs does not bind {path}")
    patches = security_manifest["patches"]
    assert isinstance(patches, list)
    for patch in patches:
        assert isinstance(patch, dict)
        path = str(patch["path"]).lstrip("/")
        entry = artifact_entries.get(path)
        if (
            not isinstance(entry, dict)
            or entry.get("type") != "file"
            or entry.get("sha256") != patch["patched_sha256"]
        ):
            raise BundleError(
                f"standalone signer rootfs lacks patched bytes for {patch['vulnerability']}"
            )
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
                    *_materials(
                        manifest,
                        versions,
                        vex=vex,
                        security_evidence=security_evidence,
                    ),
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
        "openvex_sha256": vex_manifest["document_sha256"],
        "security_evidence_sha256": security_manifest["document_sha256"],
        "schema": 2,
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


def _materials(
    manifest: dict[str, object],
    path: Path,
    *,
    vex: Path | None,
    security_evidence: Path,
) -> list[dict[str, object]]:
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
        *(
            []
            if vex is None
            else [
                {
                    "digest": {"sha256": sha256_file(vex)},
                    "uri": "git+https://gitea.misaka.ai/inator3000/runtime-images#security/openvex.json",
                }
            ]
        ),
        {
            "digest": {"sha256": sha256_file(security_evidence)},
            "uri": "git+https://gitea.misaka.ai/inator3000/runtime-images#security/evidence.json",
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
    # Omit --vex for a runtime that carries no backports and so no OpenVEX.
    canonical_scan_parser.add_argument("--vex", type=Path)
    canonical_scan_parser.add_argument("--security-evidence", type=Path, required=True)
    canonical_scan_parser.add_argument("--source-revision", required=True)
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
        "security-evidence",
    ):
        attest_parser.add_argument(f"--{name}", type=Path, required=True)
    attest_parser.add_argument("--vex", type=Path)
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
                vex=args.vex,
                security_evidence=args.security_evidence,
                source_revision=args.source_revision,
            )
        elif args.command == "validate-fixable-fixture":
            validate_fixable_fixture(args.raw)
        elif args.command == "compare-sources":
            print(
                canonical_json(compare_sources(args.left, args.right)).decode(), end=""
            )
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
                vex=args.vex,
                security_evidence=args.security_evidence,
            )
    except (BundleError, OSError, tarfile.TarError) as exc:
        raise SystemExit(f"signer-bundle: {exc}") from exc


if __name__ == "__main__":
    main()
