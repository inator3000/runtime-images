"""Dry-run of the publish workflow's `images` gate per event.

A release pushes a `python-*` and a `node-*` tag; each tag's `publish` job
publishes only its own family's images, and both need `images` to pass. If a
family tag's `images` run also built and scanned the other family, a fixable
advisory in a node image (2026-12-05: npm's bundled tar) would stop every Python
release too. Contract: a family tag builds and scans exactly the images that tag
publishes; a pull request builds and scans all of them.

The dry-run evaluates each step's `if:` the way the runner would for the event
and reads which image each running step builds or scans.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".gitea/workflows/publish.yml").read_text(encoding="utf-8")
TARGET_IMAGES = {"runtime": "python-runtime", "builder": "python-builder"}
EVENTS = {
    "pull request": ("pull_request", "refs/pull/37/merge"),
    "python tag": ("push", "refs/tags/python-3.15.2-r14"),
    "node tag": ("push", "refs/tags/node-26.13.1-r12"),
}


def job(name: str) -> str:
    match = re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z-]*:\n|\Z)",
        WORKFLOW,
        re.MULTILINE | re.DOTALL,
    )
    assert match, f"workflow has no {name} job"
    return match.group(1)


def steps(block: str) -> list[str]:
    return re.split(r"^(?=      - name: )", block, flags=re.MULTILINE)[1:]


def runs(step: str, event: str, ref: str) -> bool:
    match = re.search(r"^        if: \$\{\{ (.*) \}\}$", step, re.MULTILINE)
    if match is None:
        return True
    expression = match.group(1)
    if not re.fullmatch(r"[\w\s.'()=!&|,*/-]*", expression):
        raise AssertionError(f"unsupported step condition: {expression}")
    python = (
        expression.replace("&&", " and ")
        .replace("||", " or ")
        .replace("gitea.event_name", repr(event))
        .replace("gitea.ref", repr(ref))
        .replace("always()", "True")
    )
    python = re.sub(r"!(?!=)", " not ", python)
    return bool(
        eval(  # noqa: S307 - a closed vocabulary checked above
            python,
            {"__builtins__": {}},
            {"startsWith": lambda value, prefix: value.startswith(prefix)},
        )
    )


def gate(event: str, ref: str) -> tuple[set[str], set[str]]:
    built: set[str] = set()
    scanned: set[str] = set()
    for step in steps(job("images")):
        if not runs(step, event, ref):
            continue
        for target in re.findall(r"--target ([a-z-]+)", step):
            built.add(TARGET_IMAGES.get(target, target))
        if "/ci-kit/actions/local-image-scan@" in step:
            scanned.update(re.findall(r"^          app-name: ([a-z-]+)$", step, re.MULTILINE))
        if re.search(r"^\s+scripts/scan_node_builder\.sh \\$", step, re.MULTILINE):
            scanned.update(
                re.findall(r'"gitea\.misaka\.ai/inator3000/([a-z-]+):\$\{CI_IMAGE_TAG\}"', step)
            )
    return built, scanned


def published(family: str) -> set[str]:
    rescan = re.search(
        rf"refs/tags/{family}-\*\)\n(.*?);;", job("publish"), re.DOTALL
    )
    assert rescan, f"publish job has no {family} rescan"
    return set(re.findall(r"scan_image ([a-z-]+) \\", rescan.group(1)))


class ReleaseFamilyTests(unittest.TestCase):
    def test_each_family_publishes_its_own_images(self) -> None:
        self.assertEqual(published("python"), {"python-runtime", "python-builder"})
        self.assertEqual(
            published("node"), {"node-runtime", "node-builder", "python-node-runtime"}
        )

    def test_a_family_tag_builds_and_scans_only_the_images_it_publishes(self) -> None:
        for family in ("python", "node"):
            event, ref = EVENTS[f"{family} tag"]
            built, scanned = gate(event, ref)
            with self.subTest(family=family):
                self.assertEqual(scanned, published(family))
                self.assertEqual(built, published(family))

    def test_a_pull_request_builds_and_scans_every_image(self) -> None:
        every = published("python") | published("node")
        built, scanned = gate(*EVENTS["pull request"])
        self.assertEqual(scanned, every)
        self.assertEqual(built, every)


if __name__ == "__main__":
    unittest.main()
