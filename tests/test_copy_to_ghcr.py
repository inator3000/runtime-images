"""scripts/copy_to_ghcr.sh against a file-backed stand-in for crane.

The stand-in keeps two registries as files (manifests by digest, tags as
pointers), so the tests observe what ends up in the destination registry:
which repositories, which tags, and whether every manifest there still hashes
to the digest it was released as.
"""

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
SCRIPT = ROOT / "scripts/copy_to_ghcr.sh"
SOURCE = "source.test"
TARGET = "target.test"

FAKE_CRANE = textwrap.dedent(
    r'''
    #!/usr/bin/env python3
    import hashlib, json, os, sys
    from pathlib import Path

    root = Path(os.environ["FAKE_REGISTRY_ROOT"])

    def split(reference):
        if "@" in reference:
            repository, digest = reference.split("@", 1)
            return repository, None, digest
        repository, tag = reference.rsplit(":", 1)
        return repository, tag, None

    def resolve(reference):
        repository, tag, digest = split(reference)
        if digest is None:
            pointer = root / repository / "tags" / tag
            if not pointer.exists():
                sys.exit(f"MANIFEST_UNKNOWN {reference}")
            digest = pointer.read_text()
        blob = root / repository / "manifests" / digest
        if not blob.exists():
            sys.exit(f"MANIFEST_UNKNOWN {reference}")
        return repository, digest, blob.read_bytes()

    def put(repository, data, tag=None):
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        if os.environ.get("FAKE_CRANE_REWRITES") and repository.startswith("target.test/") and tag:
            data = data.replace(b'"schemaVersion": 2', b'"schemaVersion":2')
        (root / repository / "manifests").mkdir(parents=True, exist_ok=True)
        (root / repository / "manifests" / digest).write_bytes(data)
        stored = "sha256:" + hashlib.sha256(data).hexdigest()
        (root / repository / "manifests" / stored).write_bytes(data)
        if tag:
            (root / repository / "tags").mkdir(parents=True, exist_ok=True)
            (root / repository / "tags" / tag).write_text(stored)

    command = sys.argv[1:]
    with open(root / "argv.log", "a") as log:
        log.write(" ".join(command) + "\n")
    failing = os.environ.get("FAKE_CRANE_FAILS_ON", "")
    if failing and command[0] in ("ls", "digest") and command[1].startswith(failing):
        sys.exit("GET https://" + command[1] + ": unexpected status code 502 Bad Gateway")
    if command[:2] == ["auth", "login"]:
        assert "--password-stdin" in command
        (root / "logins.log").open("a").write(command[2] + " " + sys.stdin.read() + "\n")
    elif command[0] == "digest":
        print(resolve(command[1])[1])
    elif command[0] == "manifest":
        sys.stdout.buffer.write(resolve(command[1])[2])
    elif command[0] == "ls":
        tags = root / command[1] / "tags"
        for tag in sorted(os.listdir(tags)) if tags.exists() else []:
            print(tag)
    elif command[0] == "copy":
        source_repository, _, data = resolve(command[1])
        target_repository, tag, _ = split(command[2])
        for child in json.loads(data).get("manifests", []):
            put(target_repository, resolve(f"{source_repository}@{child['digest']}")[2])
        put(target_repository, data, tag)
    else:
        sys.exit(f"unsupported: {command}")
    '''
).lstrip()


def manifest(**fields: object) -> bytes:
    return json.dumps({"schemaVersion": 2, **fields}, indent=1).encode()


def digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class CopyToGhcrTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp())
        self.registry = self.scratch / "registry"
        self.registry.mkdir()
        crane = self.scratch / "crane"
        crane.write_text(FAKE_CRANE)
        crane.chmod(0o755)
        self.env = {
            **os.environ,
            "CRANE": str(crane),
            "FAKE_REGISTRY_ROOT": str(self.registry),
            "SOURCE_REGISTRY": SOURCE,
            "GHCR_REGISTRY": TARGET,
            "GHCR_USER": "publisher",
            "GHCR_TOKEN": "ghp-secret-value",
            "SOURCE_REGISTRY_USER": "reader",
            "SOURCE_REGISTRY_PASSWORD": "gitea-secret-value",
        }

    def tearDown(self) -> None:
        subprocess.run(["rm", "-rf", str(self.scratch)], check=True)

    def store(self, repository: str, data: bytes, tag: str | None = None) -> str:
        digest = digest_of(data)
        path = self.registry / repository / "manifests"
        path.mkdir(parents=True, exist_ok=True)
        (path / digest).write_bytes(data)
        if tag:
            (self.registry / repository / "tags").mkdir(exist_ok=True)
            (self.registry / repository / "tags" / tag).write_text(digest)
        return digest

    def release(self, name: str, tag: str) -> tuple[str, list[str]]:
        repository = f"{SOURCE}/inator3000/{name}"
        image = self.store(repository, manifest(layers=[name]))
        attestation = self.store(repository, manifest(artifactType="attestation"))
        index = manifest(
            manifests=[{"digest": image}, {"digest": attestation}]
        )
        return self.store(repository, index, tag), [image, attestation]

    def run_copy(self, *references: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *references],
            env={**self.env, **env},
            capture_output=True,
            text=True,
            timeout=60,
        )

    def target_tags(self, name: str) -> list[str]:
        tags = self.registry / TARGET / "inator3000" / name / "tags"
        return sorted(os.listdir(tags)) if tags.exists() else []

    def target_digest(self, name: str, tag: str) -> str:
        pointer = self.registry / TARGET / "inator3000" / name / "tags" / tag
        return digest_of(
            (self.registry / TARGET / "inator3000" / name / "manifests" / pointer.read_text()).read_bytes()
        )

    def test_the_three_bases_arrive_with_the_released_digests_and_children(self) -> None:
        references = []
        expected = {}
        for name, tag in (
            ("python-runtime", "3.15.2-r15"),
            ("python-builder", "3.15.2-uv0.13.7-r15"),
            ("node-builder", "26.13.1-npm12.0.2-r10"),
        ):
            digest, children = self.release(name, tag)
            references.append(f"{SOURCE}/inator3000/{name}:{tag}@{digest}")
            expected[name] = (tag, digest, children)

        result = self.run_copy(*references)

        self.assertEqual(result.returncode, 0, result.stderr)
        for name, (tag, digest, children) in expected.items():
            self.assertEqual(self.target_tags(name), [tag])
            self.assertEqual(self.target_digest(name, tag), digest)
            for child in children:
                stored = self.registry / TARGET / "inator3000" / name / "manifests" / child
                self.assertEqual(digest_of(stored.read_bytes()), child)

    def test_cosign_attachments_of_the_digest_travel_with_it(self) -> None:
        digest, _ = self.release("python-runtime", "3.15.2-r15")
        repository = f"{SOURCE}/inator3000/python-runtime"
        hexdigest = digest.removeprefix("sha256:")
        attestation = self.store(repository, manifest(layers=["vex"]), f"sha256-{hexdigest}.att")
        signature = self.store(repository, manifest(layers=["sig"]), f"sha256-{hexdigest}.sig")
        self.store(repository, manifest(layers=["other"]), "sha256-" + "0" * 64 + ".att")

        result = self.run_copy(f"{repository}:3.15.2-r15@{digest}")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.target_tags("python-runtime"),
            ["3.15.2-r15", f"sha256-{hexdigest}.att", f"sha256-{hexdigest}.sig"],
        )
        self.assertEqual(self.target_digest("python-runtime", f"sha256-{hexdigest}.att"), attestation)
        self.assertEqual(self.target_digest("python-runtime", f"sha256-{hexdigest}.sig"), signature)

    def test_images_that_are_not_public_bases_are_refused(self) -> None:
        for name in ("node-runtime", "python-node-runtime", "signer-runtime"):
            with self.subTest(name=name):
                digest, _ = self.release(name, "1-r1")
                result = self.run_copy(f"{SOURCE}/inator3000/{name}:1-r1@{digest}")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.target_tags(name), [])

    def test_a_reference_from_another_registry_or_owner_is_refused(self) -> None:
        digest, _ = self.release("python-runtime", "3.15.2-r15")
        for reference in (
            f"elsewhere.test/inator3000/python-runtime:3.15.2-r15@{digest}",
            f"{SOURCE}/someone/python-runtime:3.15.2-r15@{digest}",
            f"{SOURCE}/inator3000/python-runtime@{digest}",
            f"{SOURCE}/inator3000/python-runtime:3.15.2-r15",
        ):
            with self.subTest(reference=reference):
                self.assertEqual(self.run_copy(reference).returncode, 2)
        self.assertEqual(self.target_tags("python-runtime"), [])

    def test_a_tag_that_no_longer_names_the_digest_is_refused(self) -> None:
        old, _ = self.release("python-runtime", "3.15.2-r15")
        new = self.store(
            f"{SOURCE}/inator3000/python-runtime", manifest(manifests=[]), "3.15.2-r15"
        )
        self.assertNotEqual(old, new)

        result = self.run_copy(f"{SOURCE}/inator3000/python-runtime:3.15.2-r15@{old}")

        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.target_tags("python-runtime"), [])

    def test_a_destination_that_does_not_hold_the_released_bytes_fails(self) -> None:
        digest, _ = self.release("python-builder", "3.15.2-uv0.13.7-r15")

        result = self.run_copy(
            f"{SOURCE}/inator3000/python-builder:3.15.2-uv0.13.7-r15@{digest}",
            FAKE_CRANE_REWRITES="1",
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("expected " + digest, result.stderr)

    def test_a_released_tag_on_ghcr_never_moves(self) -> None:
        digest, _ = self.release("python-runtime", "3.15.2-r15")
        earlier = self.store(f"{TARGET}/inator3000/python-runtime", manifest(layers=["earlier"]), "3.15.2-r15")
        reference = f"{SOURCE}/inator3000/python-runtime:3.15.2-r15@{digest}"
        for env in ({}, {"FAKE_CRANE_FAILS_ON": TARGET}):
            with self.subTest(env=env):
                result = self.run_copy(reference, **env)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(self.target_digest("python-runtime", "3.15.2-r15"), earlier)

    def test_without_ghcr_credentials_nothing_is_copied(self) -> None:
        digest, _ = self.release("python-runtime", "3.15.2-r15")
        for missing in ("GHCR_USER", "GHCR_TOKEN"):
            with self.subTest(missing=missing):
                result = self.run_copy(
                    f"{SOURCE}/inator3000/python-runtime:3.15.2-r15@{digest}",
                    **{missing: ""},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("::notice::", result.stdout)
                self.assertEqual(self.target_tags("python-runtime"), [])

    def test_credentials_reach_crane_only_through_stdin(self) -> None:
        digest, _ = self.release("python-runtime", "3.15.2-r15")

        result = self.run_copy(f"{SOURCE}/inator3000/python-runtime:3.15.2-r15@{digest}")

        self.assertEqual(result.returncode, 0, result.stderr)
        argv = (self.registry / "argv.log").read_text()
        logins = (self.registry / "logins.log").read_text()
        for secret in ("ghp-secret-value", "gitea-secret-value"):
            self.assertNotIn(secret, argv)
            self.assertNotIn(secret, result.stdout + result.stderr)
            self.assertIn(secret, logins)


if __name__ == "__main__":
    unittest.main()
