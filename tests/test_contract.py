from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts.manifest import load, values


ROOT = Path(__file__).resolve().parents[1]


class RuntimeImageContractTests(unittest.TestCase):
    def test_manifest_is_exact_and_coherent(self) -> None:
        resolved = values(load())
        self.assertEqual(resolved["PYTHON_VERSION"], "3.14.6")
        self.assertEqual(resolved["UV_VERSION"], "0.11.32")
        self.assertEqual(resolved["RUNTIME_VERSION"], "3.14.6-r1")
        self.assertEqual(resolved["BUILDER_VERSION"], "3.14.6-uv0.11.32-r1")
        self.assertEqual(resolved["RELEASE_TAG"], "python-3.14.6-r1")

    def test_dockerfile_has_separate_clean_runtime_and_builder(self) -> None:
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM patched-python AS runtime", dockerfile)
        self.assertIn("FROM patched-python AS builder", dockerfile)
        runtime, builder = dockerfile.split("FROM patched-python AS builder", 1)
        self.assertIn("python -m pip --version", runtime)
        self.assertNotIn("pip install", runtime)
        self.assertIn('USER 10001:10001', runtime)
        self.assertIn('"uv==${UV_VERSION}"', builder)
        self.assertNotIn(":latest", dockerfile)
        self.assertRegex(dockerfile, r"python:3\.14\.6-slim@sha256:[0-9a-f]{64}")

    def test_security_evidence_and_vex_cover_exact_backports(self) -> None:
        evidence = json.loads((ROOT / "security/evidence.json").read_text())
        vex = json.loads((ROOT / "security/openvex.json").read_text())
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
        self.assertIn("scripts/manifest.py release-tag", workflow)
        self.assertIn("scripts/publish_image.sh", workflow)
        self.assertNotIn(":latest", workflow)
        self.assertEqual(
            len(
                re.findall(
                    r"actions/checkout@[0-9a-f]{40}",
                    workflow,
                )
            ),
            2,
        )


if __name__ == "__main__":
    unittest.main()
