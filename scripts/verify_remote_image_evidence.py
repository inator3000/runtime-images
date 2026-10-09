#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY = re.compile(r"^[a-z0-9.-]+/[a-z0-9._/-]+$")
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_EMPTY = "application/vnd.oci.empty.v1+json"
RUNNABLE_LAYER_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }
)
IN_TOTO = "application/vnd.in-toto+json"
ATTESTATION_ARTIFACT_TYPE = "application/vnd.docker.attestation.manifest.v1+json"
IN_TOTO_STATEMENT = "https://in-toto.io/Statement/v1"
# BuildKit still emits its SBOM and SLSA provenance statements with the
# in-toto v0.1 statement type; both statement generations bind the subject and
# predicate identically, so either is accepted.
IN_TOTO_STATEMENT_TYPES = frozenset(
    {"https://in-toto.io/Statement/v0.1", IN_TOTO_STATEMENT}
)
SPDX_PREDICATE = "https://spdx.dev/Document"
SLSA_V1_PREDICATE = "https://slsa.dev/provenance/v1"
SLSA_V1_BUILD_TYPE = (
    "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md"
)
# A `# syntax=docker/dockerfile:…@sha256:…` directive makes BuildKit record the
# build as the gateway frontend whose `source` is that digest-pinned Dockerfile
# frontend image; the built-in frontend is recorded as `dockerfile.v0`.
DOCKERFILE_FRONTEND_IMAGE = re.compile(
    r"^docker/dockerfile:[0-9][A-Za-z0-9._-]{0,63}@sha256:[0-9a-f]{64}$"
)
ATTESTATION_TYPE = "attestation-manifest"
SOURCE = "https://gitea.misaka.ai/inator3000/runtime-images"
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024


class EvidenceError(ValueError):
    """The remote OCI image evidence is incomplete or has the wrong identity."""


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        + b"\n"
    )


def strict_json(payload: bytes, name: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise EvidenceError(f"{name} has a duplicate JSON field")
            result[key] = value
        return result

    try:
        return json.loads(
            payload,
            object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(
                EvidenceError(f"{name} has a non-finite number: {value}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{name} is invalid JSON") from exc


def load_blob(
    path: Path,
    name: str,
    *,
    expected_digest: str | None = None,
    expected_size: int | None = None,
) -> tuple[Any, bytes]:
    if path.is_symlink() or not path.is_file():
        raise EvidenceError(f"{name} is not a regular file")
    payload = path.read_bytes()
    if not 1 <= len(payload) <= MAX_DOCUMENT_BYTES:
        raise EvidenceError(f"{name} size is invalid")
    if expected_size is not None and len(payload) != expected_size:
        raise EvidenceError(f"{name} does not match its descriptor size")
    if expected_digest is not None:
        actual = "sha256:" + hashlib.sha256(payload).hexdigest()
        if actual != expected_digest:
            raise EvidenceError(f"{name} does not match its descriptor digest")
    return strict_json(payload, name), payload


def require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{name} must be an object")
    return value


def require_digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise EvidenceError(f"{name} is not a SHA-256 digest")
    return value


def require_size(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise EvidenceError(f"{name} is invalid")
    return value


def root_descriptors(
    document: Any,
) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    index = require_mapping(document, "remote OCI index")
    if index.get("schemaVersion") != 2 or index.get("mediaType") != OCI_INDEX:
        raise EvidenceError("remote OCI root is not an image index")
    descriptors = index.get("manifests")
    if not isinstance(descriptors, list) or len(descriptors) != 2:
        raise EvidenceError(
            "remote OCI index must contain one image and one attestation"
        )
    runnable: list[dict[str, Any]] = []
    attestations: list[dict[str, Any]] = []
    for item in descriptors:
        descriptor = require_mapping(item, "OCI descriptor")
        if descriptor.get("mediaType") != OCI_MANIFEST:
            raise EvidenceError("remote OCI descriptor media type is not trusted")
        require_digest(descriptor.get("digest"), "OCI descriptor digest")
        require_size(descriptor.get("size"), "OCI descriptor size")
        require_mapping(descriptor.get("platform"), "OCI platform")
        annotations = descriptor.get("annotations", {})
        if not isinstance(annotations, dict):
            raise EvidenceError("OCI descriptor annotations are invalid")
        if annotations.get("vnd.docker.reference.type") == ATTESTATION_TYPE:
            attestations.append(descriptor)
        else:
            runnable.append(descriptor)
    if len(runnable) != 1 or len(attestations) != 1:
        raise EvidenceError("remote OCI image/attestation descriptor set is ambiguous")
    runnable_descriptor = runnable[0]
    attestation_descriptor = attestations[0]
    runnable_digest = require_digest(
        runnable_descriptor["digest"], "runnable manifest digest"
    )
    runnable_platform = require_mapping(
        runnable_descriptor["platform"], "runnable platform"
    )
    if runnable_platform != {"architecture": "amd64", "os": "linux"}:
        raise EvidenceError("runnable OCI platform must be linux/amd64")
    attestation_platform = require_mapping(
        attestation_descriptor["platform"], "attestation platform"
    )
    attestation_annotations = require_mapping(
        attestation_descriptor.get("annotations"), "attestation annotations"
    )
    if attestation_platform != {
        "architecture": "unknown",
        "os": "unknown",
    } or attestation_annotations != {
        "vnd.docker.reference.digest": runnable_digest,
        "vnd.docker.reference.type": ATTESTATION_TYPE,
    }:
        raise EvidenceError("attestation is not bound to the runnable manifest")
    return (
        runnable_descriptor,
        attestation_descriptor,
        runnable_digest,
        require_digest(attestation_descriptor["digest"], "attestation manifest digest"),
    )


def runnable_config_descriptor(document: Any) -> dict[str, Any]:
    manifest = require_mapping(document, "runnable OCI manifest")
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST:
        raise EvidenceError("runnable manifest media type is invalid")
    config = require_mapping(manifest.get("config"), "runnable config descriptor")
    if config.get("mediaType") != OCI_CONFIG:
        raise EvidenceError("runnable config media type is invalid")
    require_digest(config.get("digest"), "runnable config digest")
    require_size(config.get("size"), "runnable config size")
    layers = manifest.get("layers")
    if not isinstance(layers, list) or not layers:
        raise EvidenceError("runnable image layers are missing")
    for layer in layers:
        descriptor = require_mapping(layer, "runnable layer descriptor")
        if descriptor.get("mediaType") not in RUNNABLE_LAYER_MEDIA_TYPES:
            raise EvidenceError("runnable layer media type is not trusted")
        require_digest(descriptor.get("digest"), "runnable layer digest")
        require_size(descriptor.get("size"), "runnable layer size")
    return config


def attestation_config_descriptor(
    document: Any, *, runnable_descriptor: dict[str, Any]
) -> dict[str, Any]:
    manifest = require_mapping(document, "OCI attestation manifest")
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST:
        raise EvidenceError("attestation manifest media type is invalid")
    config = require_mapping(manifest.get("config"), "attestation config descriptor")
    if config.get("mediaType") not in {OCI_EMPTY, OCI_CONFIG}:
        raise EvidenceError("attestation config media type is invalid")
    require_digest(config.get("digest"), "attestation config digest")
    require_size(config.get("size"), "attestation config size")
    if config["mediaType"] == OCI_EMPTY:
        subject = require_mapping(manifest.get("subject"), "attestation subject")
        if manifest.get("artifactType") != ATTESTATION_ARTIFACT_TYPE or any(
            subject.get(field) != runnable_descriptor[field]
            for field in ("digest", "mediaType", "size")
        ):
            raise EvidenceError(
                "OCI artifact attestation is not bound to the runnable manifest"
            )
    return config


def verify_attestation_config(
    document: Any, *, media_type: str, statement_digests: list[str]
) -> None:
    config = require_mapping(document, "remote attestation configuration")
    if media_type == OCI_EMPTY:
        if config:
            raise EvidenceError("OCI empty attestation configuration is not empty")
        return
    if media_type != OCI_CONFIG:
        raise EvidenceError("attestation config media type is invalid")
    rootfs = require_mapping(config.get("rootfs"), "attestation config rootfs")
    diff_ids = rootfs.get("diff_ids")
    if (
        config.get("architecture") != "unknown"
        or config.get("os") != "unknown"
        or rootfs.get("type") != "layers"
        or diff_ids != statement_digests
    ):
        raise EvidenceError("legacy attestation configuration is invalid")


def verify_image_config(
    document: Any, *, revision: str, version: str, kind: str
) -> None:
    image = require_mapping(document, "remote image configuration")
    if image.get("os") != "linux" or image.get("architecture") != "amd64":
        raise EvidenceError("remote image configuration platform does not match")
    config = require_mapping(image.get("config"), "remote image config")
    labels = require_mapping(config.get("Labels"), "remote image labels")
    expected = {
        "ai.misaka.inator.runtime.kind": kind,
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.source": SOURCE,
        "org.opencontainers.image.version": version,
    }
    if any(labels.get(key) != value for key, value in expected.items()):
        raise EvidenceError("remote image labels do not match the release identity")


def attestation_layers(document: Any) -> list[dict[str, Any]]:
    manifest = require_mapping(document, "OCI attestation manifest")
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST:
        raise EvidenceError("attestation manifest media type is invalid")
    layers = manifest.get("layers")
    if not isinstance(layers, list) or len(layers) != 2:
        raise EvidenceError("attestation manifest must contain exactly two statements")
    predicates: set[str] = set()
    for layer in layers:
        descriptor = require_mapping(layer, "attestation layer descriptor")
        annotations = require_mapping(
            descriptor.get("annotations"), "attestation layer annotations"
        )
        predicate = annotations.get("in-toto.io/predicate-type")
        if descriptor.get("mediaType") != IN_TOTO or predicate not in {
            SPDX_PREDICATE,
            SLSA_V1_PREDICATE,
        }:
            raise EvidenceError("attestation layer type is not trusted")
        require_digest(descriptor.get("digest"), "attestation layer digest")
        require_size(descriptor.get("size"), "attestation layer size")
        predicates.add(predicate)
    if predicates != {SPDX_PREDICATE, SLSA_V1_PREDICATE}:
        raise EvidenceError("SBOM or SLSA v1 attestation is missing")
    return layers


def expected_subject_name(repository: str, tag: str) -> str:
    platform = urllib.parse.quote("linux/amd64", safe="")
    return f"pkg:docker/{repository}@{tag}?platform={platform}"


def statement_predicate(
    document: Any,
    *,
    predicate_type: str,
    subject_name: str,
    runnable_digest: str,
) -> dict[str, Any]:
    statement = require_mapping(document, "in-toto statement")
    subjects = statement.get("subject")
    if (
        statement.get("_type") not in IN_TOTO_STATEMENT_TYPES
        or statement.get("predicateType") != predicate_type
        or not isinstance(subjects, list)
        or len(subjects) != 1
    ):
        raise EvidenceError("in-toto statement identity is invalid")
    subject = require_mapping(subjects[0], "in-toto subject")
    digest = require_mapping(subject.get("digest"), "in-toto subject digest")
    if subject.get("name") != subject_name or digest != {
        "sha256": runnable_digest.removeprefix("sha256:")
    }:
        raise EvidenceError("in-toto subject does not match the runnable image")
    return require_mapping(statement.get("predicate"), "in-toto predicate")


def _verify_materials(value: Any, expected_digests: set[str]) -> None:
    if not isinstance(value, list) or not value:
        raise EvidenceError("SLSA v1 resolved dependencies are missing")
    present: set[str] = set()
    for item in value:
        material = require_mapping(item, "provenance dependency")
        uri = material.get("uri")
        digest = material.get("digest")
        if not isinstance(uri, str) or not uri or not isinstance(digest, dict):
            raise EvidenceError("provenance dependency identity is invalid")
        sha256 = digest.get("sha256")
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise EvidenceError("provenance dependency digest is invalid")
        present.add(f"sha256:{sha256}")
    if not expected_digests <= present:
        raise EvidenceError("provenance does not contain every pinned base digest")


def verify_provenance(
    predicate: dict[str, Any],
    *,
    revision: str,
    version_arg: str,
    version: str,
    target: str,
    material_digests: set[str],
    runner_evidence_digest: str | None,
    release_evidence_digest: str | None,
    release_evidence_uri: str | None,
) -> tuple[str, str, str]:
    definition = require_mapping(
        predicate.get("buildDefinition"), "SLSA v1 build definition"
    )
    details = require_mapping(predicate.get("runDetails"), "SLSA v1 run details")
    if definition.get("buildType") != SLSA_V1_BUILD_TYPE:
        raise EvidenceError("SLSA v1 build type is not BuildKit")
    external = require_mapping(
        definition.get("externalParameters"), "SLSA v1 external parameters"
    )
    request = require_mapping(external.get("request"), "provenance build request")
    args = require_mapping(request.get("args"), "provenance build arguments")
    frontend = request.get("frontend")
    if frontend == "gateway.v0":
        source = args.get("source")
        if (
            not isinstance(source, str)
            or not DOCKERFILE_FRONTEND_IMAGE.fullmatch(source)
            or args.get("cmdline", source) != source
        ):
            raise EvidenceError(
                "provenance gateway frontend is not a digest-pinned Dockerfile frontend"
            )
    elif frontend != "dockerfile.v0":
        raise EvidenceError("provenance frontend is not the Dockerfile frontend")
    expected = {
        "build-arg:IMAGE_REVISION": revision,
        f"build-arg:{version_arg}": version,
        "target": target,
    }
    if any(args.get(key) != value for key, value in expected.items()):
        raise EvidenceError("provenance build arguments do not match the release")
    actual_runner_evidence = args.get("build-arg:RELEASE_RUNNER_EVIDENCE_SHA256")
    if (
        not isinstance(actual_runner_evidence, str)
        or not DIGEST.fullmatch(actual_runner_evidence)
        or (
            runner_evidence_digest is not None
            and actual_runner_evidence != runner_evidence_digest
        )
    ):
        raise EvidenceError("provenance runner evidence does not match the release")
    actual_release_evidence = args.get("build-arg:RELEASE_AUTHORITY_EVIDENCE_SHA256")
    if (
        not isinstance(actual_release_evidence, str)
        or not DIGEST.fullmatch(actual_release_evidence)
        or (
            release_evidence_digest is not None
            and actual_release_evidence != release_evidence_digest
        )
    ):
        raise EvidenceError("provenance authority evidence does not match the release")
    actual_release_evidence_uri = args.get("build-arg:RELEASE_AUTHORITY_EVIDENCE_URI")
    if (
        not isinstance(actual_release_evidence_uri, str)
        or not re.fullmatch(
            r"https://gitea\.misaka\.ai/api/packages/inator3000/generic/"
            r"release-evidence/[A-Za-z0-9][A-Za-z0-9._+-]{0,255}/"
            r"release-evidence\.json",
            actual_release_evidence_uri,
        )
        or (
            release_evidence_uri is not None
            and actual_release_evidence_uri != release_evidence_uri
        )
    ):
        raise EvidenceError(
            "provenance authority evidence URI does not match the release"
        )
    if request.get("secrets", []) != [] or request.get("ssh", []) != []:
        raise EvidenceError("provenance unexpectedly records secret or SSH inputs")
    internal = require_mapping(
        definition.get("internalParameters"), "SLSA v1 internal parameters"
    )
    if not isinstance(internal.get("buildConfig"), dict) or not internal["buildConfig"]:
        raise EvidenceError("maximum-mode BuildKit build configuration is missing")
    _verify_materials(definition.get("resolvedDependencies"), material_digests)
    metadata = require_mapping(details.get("metadata"), "SLSA v1 metadata")
    # The SLSA v1 schema spells it `invocationId`. BuildKit writes that from
    # v0.28 on (in-toto-golang >= 0.10; Docker Engine 29.8.2 on
    # gitea-runner-release embeds BuildKit 0.33.1); BuildKit 0.26.2 on
    # inator-dev wrote `invocationID`. The daemon's BuildKit decides, not the
    # buildx client. Exactly one of the two must name the build.
    invocation_keys = [
        key for key in ("invocationId", "invocationID") if key in metadata
    ]
    if len(invocation_keys) > 1:
        raise EvidenceError("SLSA v1 invocation identity is ambiguous")
    invocation_id = metadata.get(invocation_keys[0]) if invocation_keys else None
    completeness = require_mapping(
        metadata.get("buildkit_completeness"), "SLSA v1 completeness"
    )
    if not isinstance(invocation_id, str) or not invocation_id:
        raise EvidenceError("SLSA v1 invocation identity is missing")
    if completeness.get("request") is not True:
        raise EvidenceError("SLSA v1 request completeness is not asserted")
    return (
        actual_runner_evidence,
        actual_release_evidence,
        actual_release_evidence_uri,
    )


def verify_sbom(predicate: dict[str, Any]) -> None:
    creation = require_mapping(predicate.get("creationInfo"), "SPDX creation info")
    creators = creation.get("creators")
    packages = predicate.get("packages")
    if (
        predicate.get("SPDXID") != "SPDXRef-DOCUMENT"
        or predicate.get("dataLicense") != "CC0-1.0"
        or not isinstance(predicate.get("spdxVersion"), str)
        or not predicate["spdxVersion"].startswith("SPDX-2.")
        or not isinstance(predicate.get("documentNamespace"), str)
        or not predicate["documentNamespace"].startswith("https://")
        or not isinstance(creators, list)
        or not creators
        or any(not isinstance(value, str) or not value for value in creators)
        or not isinstance(packages, list)
        or not packages
        or any(not isinstance(value, dict) for value in packages)
    ):
        raise EvidenceError("remote SPDX SBOM identity is incomplete")


def verify(
    *,
    root: Any,
    runnable: Any,
    config: Any,
    attestation: Any,
    attestation_config: Any,
    statements: dict[str, Any],
    reference: str,
    repository: str,
    tag: str,
    revision: str,
    version: str,
    kind: str,
    target: str,
    version_arg: str,
    material_digests: set[str],
    runner_evidence_digest: str | None,
    release_evidence_digest: str | None,
    release_evidence_uri: str | None,
) -> dict[str, Any]:
    if (
        not REPOSITORY.fullmatch(repository)
        or not COMMIT.fullmatch(revision)
        or not version
        or not re.fullmatch(r"[A-Za-z0-9._-]+", tag)
        or not re.fullmatch(r"[a-z0-9-]+", kind)
        or not re.fullmatch(r"[A-Za-z0-9_-]+", target)
        or not re.fullmatch(r"[A-Z][A-Z0-9_]+", version_arg)
        or not reference.startswith(f"{repository}@")
        or not material_digests
        or any(not DIGEST.fullmatch(value) for value in material_digests)
        or (
            runner_evidence_digest is not None
            and not DIGEST.fullmatch(runner_evidence_digest)
        )
        or (
            release_evidence_digest is not None
            and not DIGEST.fullmatch(release_evidence_digest)
        )
        or (
            release_evidence_uri is not None
            and not re.fullmatch(
                r"https://gitea\.misaka\.ai/api/packages/inator3000/generic/"
                r"release-evidence/[A-Za-z0-9][A-Za-z0-9._+-]{0,255}/"
                r"release-evidence\.json",
                release_evidence_uri,
            )
        )
    ):
        raise EvidenceError("remote image evidence input is invalid")
    expected_digest = require_digest(
        reference.removeprefix(f"{repository}@"), "remote image digest"
    )
    runnable_descriptor, _, runnable_digest, attestation_digest = root_descriptors(root)
    runnable_config_descriptor(runnable)
    verify_image_config(config, revision=revision, version=version, kind=kind)
    attestation_config_value = attestation_config_descriptor(
        attestation, runnable_descriptor=runnable_descriptor
    )
    layers = attestation_layers(attestation)
    statement_digests = [
        require_digest(layer["digest"], "attestation layer digest") for layer in layers
    ]
    verify_attestation_config(
        attestation_config,
        media_type=attestation_config_value["mediaType"],
        statement_digests=statement_digests,
    )
    expected_layer_digests = set(statement_digests)
    if set(statements) != expected_layer_digests:
        raise EvidenceError(
            "fetched in-toto statements do not match the attestation manifest"
        )
    subject = expected_subject_name(repository, tag)
    predicates: dict[str, dict[str, Any]] = {}
    for layer in layers:
        layer_digest = layer["digest"]
        predicate_type = layer["annotations"]["in-toto.io/predicate-type"]
        predicates[predicate_type] = statement_predicate(
            statements[layer_digest],
            predicate_type=predicate_type,
            subject_name=subject,
            runnable_digest=runnable_digest,
        )
    verify_sbom(predicates[SPDX_PREDICATE])
    (
        actual_runner_evidence_digest,
        actual_release_evidence_digest,
        actual_release_evidence_uri,
    ) = verify_provenance(
        predicates[SLSA_V1_PREDICATE],
        revision=revision,
        version_arg=version_arg,
        version=version,
        target=target,
        material_digests=material_digests,
        runner_evidence_digest=runner_evidence_digest,
        release_evidence_digest=release_evidence_digest,
        release_evidence_uri=release_evidence_uri,
    )
    return {
        "attestationManifestDigest": attestation_digest,
        "imageDigest": expected_digest,
        "kind": kind,
        "platform": "linux/amd64",
        "repository": repository,
        "releaseAuthorityEvidenceDigest": actual_release_evidence_digest,
        "releaseAuthorityEvidenceUri": actual_release_evidence_uri,
        "revision": revision,
        "runnerEvidenceDigest": actual_runner_evidence_digest,
        "runnableManifestDigest": runnable_digest,
        "schema": 1,
        "target": target,
        "version": version,
    }


def verify_files(args: argparse.Namespace) -> dict[str, Any]:
    reference_digest = require_digest(
        args.reference.removeprefix(f"{args.repository}@"), "remote image digest"
    )
    root, _ = load_blob(args.root, "remote OCI index", expected_digest=reference_digest)
    runnable_descriptor, attestation_descriptor, _, _ = root_descriptors(root)
    runnable, _ = load_blob(
        args.runnable,
        "runnable OCI manifest",
        expected_digest=runnable_descriptor["digest"],
        expected_size=runnable_descriptor["size"],
    )
    config_descriptor = runnable_config_descriptor(runnable)
    config, _ = load_blob(
        args.config,
        "remote image configuration",
        expected_digest=config_descriptor["digest"],
        expected_size=config_descriptor["size"],
    )
    attestation, _ = load_blob(
        args.attestation,
        "OCI attestation manifest",
        expected_digest=attestation_descriptor["digest"],
        expected_size=attestation_descriptor["size"],
    )
    attestation_config_value = attestation_config_descriptor(
        attestation, runnable_descriptor=runnable_descriptor
    )
    attestation_config, _ = load_blob(
        args.attestation_config,
        "remote attestation configuration",
        expected_digest=attestation_config_value["digest"],
        expected_size=attestation_config_value["size"],
    )
    layers = attestation_layers(attestation)
    statements: dict[str, Any] = {}
    for layer in layers:
        digest = layer["digest"]
        path = args.statements / f"{digest.removeprefix('sha256:')}.json"
        statement, _ = load_blob(
            path,
            "in-toto statement",
            expected_digest=digest,
            expected_size=layer["size"],
        )
        statements[digest] = statement
    unexpected = [
        path
        for path in args.statements.iterdir()
        if path.name
        not in {f"{layer['digest'].removeprefix('sha256:')}.json" for layer in layers}
    ]
    if unexpected:
        raise EvidenceError("unexpected remote attestation statement file")
    return verify(
        root=root,
        runnable=runnable,
        config=config,
        attestation=attestation,
        attestation_config=attestation_config,
        statements=statements,
        reference=args.reference,
        repository=args.repository,
        tag=args.tag,
        revision=args.revision,
        version=args.version,
        kind=args.kind,
        target=args.target,
        version_arg=args.version_arg,
        material_digests=set(args.material_digest),
        runner_evidence_digest=args.runner_evidence_digest,
        release_evidence_digest=args.release_evidence_digest,
        release_evidence_uri=args.release_evidence_uri,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--runnable", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--attestation", required=True, type=Path)
    parser.add_argument("--attestation-config", required=True, type=Path)
    parser.add_argument("--statements", required=True, type=Path)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--kind", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--version-arg", required=True)
    parser.add_argument("--material-digest", required=True, action="append")
    parser.add_argument("--runner-evidence-digest")
    parser.add_argument("--release-evidence-digest")
    parser.add_argument("--release-evidence-uri")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("remote image evidence receipt already exists")
    try:
        if args.statements.is_symlink() or not args.statements.is_dir():
            raise EvidenceError("statement collection is not a real directory")
        receipt = verify_files(args)
        args.output.write_bytes(canonical_json(receipt))
        args.output.chmod(0o444)
    except (EvidenceError, OSError) as exc:
        raise SystemExit(f"remote-image-evidence: {exc}") from exc


if __name__ == "__main__":
    main()
