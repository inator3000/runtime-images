from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSERT_SOURCE = ROOT / "scripts/assert_clean_release_source.sh"


class AssertCleanReleaseSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.home = self.root / "git-home"
        self.home.mkdir()
        subprocess.run(
            ["/usr/bin/git", "init", "--initial-branch", "main", self.repository],
            check=True,
            capture_output=True,
        )
        (self.repository / "tracked.txt").write_text("trusted\n")
        subprocess.run(
            ["/usr/bin/git", "-C", str(self.repository), "add", "tracked.txt"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "/usr/bin/git",
                "-C",
                str(self.repository),
                "-c",
                "user.name=Runtime Tests",
                "-c",
                "user.email=runtime@example.invalid",
                "commit",
                "-m",
                "fixture",
            ],
            check=True,
            capture_output=True,
        )
        self.revision = subprocess.run(
            ["/usr/bin/git", "-C", str(self.repository), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_assertion(
        self, revision: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                str(ASSERT_SOURCE),
                str(self.repository),
                revision or self.revision,
                str(self.home),
            ],
            env={
                **os.environ,
                "GIT_DIR": str(self.root / "attacker.git"),
                "GIT_WORK_TREE": str(self.root / "attacker-worktree"),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.fsmonitor",
                "GIT_CONFIG_VALUE_0": "attacker-command",
            },
            check=False,
            capture_output=True,
            text=True,
        )

    def test_accepts_only_the_clean_exact_revision(self) -> None:
        result = self.run_assertion()
        self.assertEqual(result.returncode, 0, result.stderr)

        wrong = self.run_assertion("f" * 40)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertIn("requested revision", wrong.stderr)

    def test_rejects_tracked_staged_and_untracked_changes(self) -> None:
        mutations = ("tracked", "staged", "untracked")
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                subprocess.run(
                    ["/usr/bin/git", "-C", str(self.repository), "reset", "--hard"],
                    check=True,
                    capture_output=True,
                )
                (self.repository / "untracked.txt").unlink(missing_ok=True)
                if mutation == "untracked":
                    (self.repository / "untracked.txt").write_text("surprise\n")
                else:
                    (self.repository / "tracked.txt").write_text("changed\n")
                    if mutation == "staged":
                        subprocess.run(
                            [
                                "/usr/bin/git",
                                "-C",
                                str(self.repository),
                                "add",
                                "tracked.txt",
                            ],
                            check=True,
                        )
                result = self.run_assertion()
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
